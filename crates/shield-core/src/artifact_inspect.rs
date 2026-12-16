//! 只读产物检查，实际设备和渠道结论另外记录。
use crate::protection_report::{checked_archive, file_sha256, report_path};
use anyhow::{ensure, Context, Result};
use goblin::elf::{program_header::PT_LOAD, Elf};
use serde::Serialize;
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::Read,
    path::Path,
};

const MAX_SO: u64 = 256 << 20;

#[derive(Serialize)]
struct Library {
    name: String,
    abi: &'static str,
    size: u64,
    elf_16k: bool,
    zip_16k: Option<bool>,
    needed: Vec<String>,
    unresolved: Vec<String>,
}

fn library(name: String, bytes: &[u8], zip_16k: Option<bool>) -> Result<Library> {
    let elf = Elf::parse(bytes).context("无法解析 ELF")?;
    ensure!(
        elf.header.e_type == goblin::elf::header::ET_DYN,
        "不是动态库"
    );
    let abi = match (elf.header.e_machine, elf.is_64) {
        (183, true) => "arm64-v8a",
        (40, false) => "armeabi-v7a",
        (62, true) => "x86_64",
        (3, false) => "x86",
        (243, true) => "riscv64",
        _ => "unknown",
    };
    let mut loads = elf
        .program_headers
        .iter()
        .filter(|p| p.p_type == PT_LOAD)
        .peekable();
    ensure!(loads.peek().is_some(), "缺少可加载段");
    let mut aligned = true;
    for p in loads {
        ensure!(
            p.p_filesz <= p.p_memsz
                && p.p_offset
                    .checked_add(p.p_filesz)
                    .is_some_and(|end| end <= bytes.len() as u64),
            "ELF 段越界"
        );
        aligned &= p.p_align.is_power_of_two()
            && p.p_align >= 16384
            && p.p_offset % 16384 == p.p_vaddr % 16384;
    }
    Ok(Library {
        name,
        abi,
        size: bytes.len() as u64,
        elf_16k: aligned,
        zip_16k,
        needed: elf.libraries.iter().map(|n| n.to_string()).collect(),
        unresolved: vec![],
    })
}
fn resolve(libs: &mut [Library]) {
    let names: BTreeSet<_> = libs
        .iter()
        .map(|l| (l.abi, l.name.rsplit('/').next().unwrap().to_owned()))
        .collect();
    for lib in libs {
        for dep in &lib.needed {
            if !matches!(
                dep.as_str(),
                "libc.so"
                    | "liblog.so"
                    | "libm.so"
                    | "libz.so"
                    | "libdl.so"
                    | "libandroid.so"
                    | "libGLESv2.so"
                    | "libGLESv3.so"
                    | "libEGL.so"
                    | "libOpenSLES.so"
                    | "libjnigraphics.so"
                    | "libvulkan.so"
                    | "libmediandk.so"
                    | "libaaudio.so"
            ) && !names.contains(&(lib.abi, dep.clone()))
            {
                lib.unresolved.push(dep.clone());
            }
        }
    }
}

fn frameworks(name: &str, found: &mut BTreeSet<&'static str>) {
    for (suffix, label) in [
        ("/libflutter.so", "Flutter"),
        ("/libreactnative.so", "React Native"),
        ("/libreactnativejni.so", "React Native"),
        ("/libunity.so", "Unity"),
        ("/libweexcore.so", "Weex"),
        ("assets/index.android.bundle", "React Native"),
    ] {
        if name.ends_with(suffix) {
            found.insert(label);
        }
    }
    if name.contains("assets/apps/") && name.ends_with("/www/manifest.json") {
        found.insert("uni-app");
    }
}

fn metrics(path: &Path, sha: &str) -> Result<Value> {
    let report = report_path(path);
    if !report.try_exists()? {
        return Ok(Value::Null);
    }
    ensure!(
        report.symlink_metadata()?.is_file() && report.metadata()?.len() <= 64 << 20,
        "报告过大或不可读"
    );
    let data: Value = serde_json::from_reader(std::io::BufReader::new(fs::File::open(report)?))?;
    ensure!(
        data["output_sha256"].as_str() == Some(sha),
        "报告与当前产物摘要不匹配"
    );
    let mut result = json!({});
    for key in [
        "selected_methods",
        "verified_methods",
        "required_methods",
        "conversion_success_percent",
        "method_coverage_percent",
        "instruction_coverage_percent",
        "required_coverage_percent",
        "selected_instruction_bytes",
        "protected_instruction_bytes",
    ] {
        if data["metrics"][key].is_number() {
            result[key] = data["metrics"][key].clone();
        }
    }
    if result["required_methods"].as_u64() == Some(0) {
        result
            .as_object_mut()
            .unwrap()
            .remove("required_coverage_percent");
    }
    if let Some(rows) = data["methods"].as_array() {
        let skipped = rows
            .iter()
            .filter(|m| m["transform_status"] == "skipped")
            .count();
        if !rows.is_empty() || result["selected_methods"].is_number() {
            result["skipped_methods"] = skipped.into();
        }
    }
    Ok(result)
}

pub fn inspect(path: &Path) -> Result<Value> {
    let mut libs = vec![];
    let mut signals = BTreeSet::new();
    let mut resources = 0;
    let mut modules = BTreeMap::<String, usize>::new();
    let mut dex = 0;
    let extension = path
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();
    let mut sha = None;
    let mut size = None;
    let mut report = Value::Null;
    if path.is_dir() || extension == "so" {
        for item in walkdir::WalkDir::new(path)
            .follow_root_links(false)
            .max_depth(8)
        {
            let item = item?;
            if !item.file_type().is_file() || !item.file_name().to_string_lossy().ends_with(".so") {
                continue;
            }
            ensure!(
                libs.len() < 1024 && item.metadata()?.len() <= MAX_SO,
                "库数量或体积超出限制"
            );
            let name = if path.is_dir() {
                item.path()
                    .strip_prefix(path)?
                    .to_string_lossy()
                    .replace('\\', "/")
            } else {
                item.file_name().to_string_lossy().into_owned()
            };
            let mut bytes = vec![];
            fs::File::open(item.path())?
                .take(MAX_SO + 1)
                .read_to_end(&mut bytes)?;
            ensure!(bytes.len() as u64 <= MAX_SO, "动态库超出读取限制");
            libs.push(library(name, &bytes, None)?);
        }
        ensure!(!libs.is_empty(), "未找到可读的 SO 文件");
    } else {
        ensure!(
            matches!(extension.as_str(), "apk" | "aab"),
            "仅支持 APK、AAB、SO 或库目录"
        );
        size = Some(path.metadata()?.len());
        let mut archive = checked_archive(path)?;
        let mut total = 0;
        for i in 0..archive.len() {
            let mut entry = archive.by_index(i)?;
            let name = entry.name()?.into_owned();
            if entry.is_dir() {
                continue;
            }
            frameworks(&name, &mut signals);
            let rel = if extension == "aab" {
                let Some((module, rel)) = name.split_once('/') else {
                    continue;
                };
                if rel == "manifest/AndroidManifest.xml"
                    || rel.starts_with("assets/")
                    || rel.starts_with("dex/")
                {
                    let count = modules.entry(module.to_owned()).or_default();
                    *count += usize::from(rel.starts_with("assets/"));
                }
                rel
            } else {
                &name
            };
            if rel.starts_with("assets/") || rel.starts_with("res/") {
                resources += 1;
            }
            if rel
                .strip_prefix("dex/")
                .unwrap_or(rel)
                .starts_with("classes")
                && rel.ends_with(".dex")
            {
                dex += 1;
            }
            if rel.starts_with("lib/") && rel.ends_with(".so") {
                ensure!(
                    libs.len() < 1024 && entry.size() <= MAX_SO,
                    "库数量或体积超出限制"
                );
                total += entry.size();
                ensure!(total <= 1024u64 << 20, "库解压总量超出限制");
                let aligned = if extension == "apk"
                    && entry.compression() == zip::CompressionMethod::Stored
                {
                    Some(entry.data_start().context("缺少偏移")? % 16384 == 0)
                } else {
                    None
                };
                let mut data = Vec::new();
                let expected = entry.size();
                (&mut entry).take(expected + 1).read_to_end(&mut data)?;
                ensure!(data.len() as u64 == expected, "库长度不匹配");
                libs.push(library(name, &data, aligned)?);
            }
        }
        let hash = file_sha256(path)?;
        report = metrics(path, &hash)?;
        sha = Some(hash);
    }
    resolve(&mut libs);
    libs.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(
        json!({"sha256":sha,"bytes":size,"frameworks":signals,"libraries":libs,"resources":resources,"modules":modules,"dex":dex,"metrics":report}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn 拒绝损坏库且识别混合框架() {
        assert!(library("x.so".into(), b"bad", None).is_err());
        let mut found = BTreeSet::new();
        frameworks("lib/arm64-v8a/libflutter.so", &mut found);
        frameworks("assets/index.android.bundle", &mut found);
        assert_eq!(found.len(), 2);
    }
    #[test]
    fn 报告必须绑定最终产物且只返回指标() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("app.apk");
        fs::write(
            report_path(&p),
            r#"{"output_sha256":"abc","metrics":{"verified_methods":2,"path":"secret"}}"#,
        )
        .unwrap();
        assert!(metrics(&p, "other").is_err());
        assert_eq!(metrics(&p, "abc").unwrap(), json!({"verified_methods":2}));
        let fixture = json!({"output_sha256":"abc","metrics":{"selected_methods":35,"verified_methods":28,"method_coverage_percent":80,"protected_instruction_bytes":5642,"selected_instruction_bytes":6158,"instruction_coverage_percent":91.62,"conversion_success_percent":100,"required_methods":0,"required_coverage_percent":100},
            "methods":vec![json!({"transform_status":"skipped"});7]});
        fs::write(report_path(&p), fixture.to_string()).unwrap();
        let result = metrics(&p, "abc").unwrap();
        assert_eq!(result["skipped_methods"], 7);
        assert_eq!(result["method_coverage_percent"], 80);
        assert_eq!(result["instruction_coverage_percent"], 91.62);
        assert_eq!(result["conversion_success_percent"], 100);
        assert!(result.get("required_coverage_percent").is_none());
    }
}
