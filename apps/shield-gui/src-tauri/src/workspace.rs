//! 使用独立的项目记录保存可复用配置，不保存口令、授权材料或任务日志。
use crate::{
    app_paths::find_apksigner_path,
    cert_store::CertificateStoreState,
    task_manager::{TaskKind, TaskSnapshot, TaskStatus},
};
use rusqlite::{params, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{fs, path::Path};
use tauri::State;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Channel {
    project: String,
    channel: String,
    input: String,
    directory: String,
    certificate: String,
    profile: String,
    prefixes: String,
    runtime_cert: String,
    local_bundle: bool,
    delivery: bool,
    byos: String,
    identity: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Job {
    id: String,
    config: Channel,
    output: String,
    digest: String,
    credential: String,
    status: String,
    parent: Option<String>,
}

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Workspace {
    projects: Vec<Channel>,
    jobs: Vec<Job>,
}

#[tauri::command]
pub(crate) fn load_workspace(store: State<'_, CertificateStoreState>) -> Result<Workspace, String> {
    let data: Option<String> = store
        .open()?
        .query_row(
            "SELECT value FROM app_state WHERE key='workflow_v1'",
            [],
            |r| r.get(0),
        )
        .optional()
        .map_err(|e| e.to_string())?;
    match data {
        Some(s) => serde_json::from_str(&s).map_err(|_| "项目记录损坏，已停止写入".to_owned()),
        None => Ok(Workspace::default()),
    }
}

#[tauri::command]
pub(crate) fn save_workspace(
    store: State<'_, CertificateStoreState>,
    data: Workspace,
) -> Result<(), String> {
    let json = serde_json::to_string(&data).map_err(|e| e.to_string())?;
    if json.len() > 8 << 20 {
        return Err("项目和等待队列超过 8 MiB".into());
    }
    store.open()?.execute("INSERT INTO app_state(key,value) VALUES('workflow_v1',?1) ON CONFLICT(key) DO UPDATE SET value=excluded.value",[json]).map_err(|e|e.to_string())?;
    Ok(())
}

#[tauri::command]
pub(crate) async fn inspect_artifact(path: String) -> Result<Value, String> {
    tokio::task::spawn_blocking(move || {
        shield_core::artifact_inspect::inspect(Path::new(&path)).map_err(|e| format!("{e:#}"))
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
pub(crate) async fn credential_stamp(
    store: State<'_, CertificateStoreState>,
    id: String,
    byos: String,
) -> Result<String, String> {
    let cert = store.get_certificate(&id)?.ok_or("找不到签名证书")?;
    let revision = if byos.is_empty() {
        String::new()
    } else {
        crate::byos::load(&store, &byos)?;
        store
            .open()?
            .query_row(
                "SELECT value FROM app_state WHERE key=?1",
                [format!("byos_profile:{byos}")],
                |r| r.get::<_, String>(0),
            )
            .map_err(|e| e.to_string())?
    };
    tokio::task::spawn_blocking(move || {
        use sha2::{Digest, Sha256};
        let mut hash = Sha256::new();
        let mut f = fs::File::open(cert.keystore_path).map_err(|_| "无法读取证书")?;
        std::io::copy(&mut f, &mut hash).map_err(|_| "证书读取中断")?;
        hash.update(cert.updated_at.to_le_bytes());
        hash.update(cert.key_alias);
        hash.update(revision);
        Ok(format!("{:x}", hash.finalize()))
    })
    .await
    .map_err(|e| e.to_string())?
}

pub(crate) fn record(
    store: &CertificateStoreState,
    task: &TaskSnapshot,
    failure_code: Option<shield_core::diagnostic::FailureCode>,
) -> Result<(), String> {
    if !matches!(
        task.kind,
        TaskKind::Protect | TaskKind::IosProtect | TaskKind::Sign
    ) {
        return Ok(());
    }
    let mut stages = std::collections::BTreeMap::<String, u64>::new();
    let mut previous = task.started_at_ms;
    let mut name = "prepare";
    for log in &task.logs {
        *stages.entry(name.to_owned()).or_default() += log.timestamp_ms.saturating_sub(previous);
        name = &log.step;
        previous = log.timestamp_ms;
    }
    let conn = store.open()?;
    let config = conn
        .query_row(
            "SELECT value FROM app_state WHERE key='workflow_v1'",
            [],
            |r| r.get::<_, String>(0),
        )
        .optional()
        .map_err(|e| e.to_string())?
        .and_then(|s| serde_json::from_str::<Workspace>(&s).ok())
        .and_then(|data| data.jobs.into_iter().find(|j| j.id == task.task_id))
        .map(|j| j.config);
    // 留存完成时的数值快照。导出时不再读取可能被覆盖的产物。
    let artifact = if task.status == TaskStatus::Succeeded && task.kind != TaskKind::IosProtect {
        shield_core::artifact_inspect::inspect(Path::new(&task.output_path)).ok().map(|v|{
            let libs = v["libraries"].as_array().map_or(&[][..],Vec::as_slice);
            json!({"sha256":v["sha256"],"metrics":v["metrics"],"resources":v["resources"],"dex":v["dex"],
                "libraries":libs.len(),"elf_issues":libs.iter().filter(|l|l["elf_16k"]==false).count(),
                "zip_issues":libs.iter().filter(|l|l["zip_16k"]==false).count(),
                "unresolved":libs.iter().filter(|l|l["unresolved"].as_array().is_some_and(|a|!a.is_empty())).count()})
        })
    } else {
        None
    };
    let summary = json!({"id":task.task_id,"kind":task.kind,"status":task.status,"step":task.current_step,
        "input":task.input_path,"output":task.output_path,"started":task.started_at_ms,
        "elapsed":task.finished_at_ms.unwrap_or(previous).saturating_sub(task.started_at_ms),
        "project":config.as_ref().map(|c|&c.project),"channel":config.as_ref().map(|c|&c.channel),
        "artifact":artifact,"failure":task.pvm2_failure,"reason":failure_code,"signed": task.status==TaskStatus::Succeeded && (task.signing_started || task.kind==TaskKind::Sign || config.is_some()),
        "stages":stages,"before":file_size(&task.input_path),
        "after":if task.status==TaskStatus::Succeeded{file_size(&task.output_path)}else{None}});
    conn.execute("INSERT INTO workflow_history(id,started,summary) VALUES(?1,?2,?3) ON CONFLICT(id) DO NOTHING",
        params![task.task_id,task.started_at_ms as i64,summary.to_string()]).map_err(|e|e.to_string())?;
    Ok(())
}

fn file_size(path: &str) -> Option<u64> {
    fs::metadata(path)
        .ok()
        .filter(|m| m.is_file())
        .map(|m| m.len())
}

#[tauri::command]
pub(crate) fn history_page(
    store: State<'_, CertificateStoreState>,
    offset: u32,
) -> Result<Vec<Value>, String> {
    let conn = store.open()?;
    let mut stmt = conn
        .prepare("SELECT summary FROM workflow_history ORDER BY started DESC,id LIMIT 50 OFFSET ?1")
        .map_err(|e| e.to_string())?;
    let rows = stmt
        .query_map([offset], |r| r.get::<_, String>(0))
        .map_err(|e| e.to_string())?;
    rows.map(|r| serde_json::from_str(&r.map_err(|e| e.to_string())?).map_err(|e| e.to_string()))
        .collect()
}

#[tauri::command]
pub(crate) async fn verify_output(app: tauri::AppHandle, path: String) -> Result<bool, String> {
    let signer = find_apksigner_path(&app);
    tokio::task::spawn_blocking(move || {
        let p = Path::new(&path);
        if p.extension().is_some_and(|s| s.eq_ignore_ascii_case("apk")) {
            return shield_core::check_apk(p, signer.as_deref())
                .map(|c| c.is_signed)
                .map_err(|e| e.to_string());
        }
        if !p.extension().is_some_and(|s| s.eq_ignore_ascii_case("aab")) {
            return Err("不支持的签名格式".to_owned());
        }
        let output = shield_core::utils::no_window_command("jarsigner")
            .args(["-J-Duser.language=en", "-verify"])
            .arg(p)
            .output()
            .map_err(|e| e.to_string())?;
        Ok(output.status.success()
            && String::from_utf8_lossy(&output.stdout)
                .lines()
                .any(|l| l.trim() == "jar verified."))
    })
    .await
    .map_err(|e| e.to_string())?
}

fn comparison(rows: &[Value], html: bool) -> Result<String, String> {
    let safe: Vec<_> = rows
        .iter()
        .map(|v| {
            let mut item = json!({});
            for key in [
                "kind", "status", "started", "step", "elapsed", "stages", "before", "after",
                "artifact", "failure", "reason", "signed",
            ] {
                item[key] = v[key].clone();
            }
            item
        })
        .collect();
    let json = serde_json::to_string_pretty(&safe).map_err(|e| e.to_string())?;
    if !html {
        return Ok(json);
    }
    let escape = |s: &str| {
        s.replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
    };
    let mut output = String::from(
        r#"<!doctype html><html lang="zh"><meta charset="utf-8"><title>Shellsmith · 结果对比</title><style>body{font:16px system-ui;margin:5%;color:#183449}table{border-collapse:collapse;width:100%}td,th{border-bottom:1px solid #ccc;padding:12px;text-align:left;overflow-wrap:anywhere}pre{white-space:pre-wrap}</style><h1>Shellsmith · 结果对比</h1><table><tr><th>指标</th><th>基线</th><th>对照</th></tr>"#,
    );
    for (name, key) in [
        ("状态", "/status"),
        ("耗时 ms", "/elapsed"),
        ("输入 B", "/before"),
        ("输出 B", "/after"),
        ("方法覆盖率 %", "/artifact/metrics/method_coverage_percent"),
        ("动态库", "/artifact/libraries"),
        ("资源", "/artifact/resources"),
        ("签名流程完成", "/signed"),
    ] {
        output.push_str(&format!("<tr><th>{name}</th>"));
        for item in &safe {
            let cell = item
                .pointer(key)
                .filter(|v| !v.is_null())
                .map_or_else(|| "—".into(), Value::to_string);
            output.push_str(&format!("<td>{}</td>", escape(&cell)));
        }
        output.push_str("</tr>");
    }
    Ok(format!(
        "{output}</table><h2>详细指标</h2><pre>{}</pre></html>",
        escape(&json)
    ))
}

#[tauri::command]
pub(crate) async fn export_comparison(
    app: tauri::AppHandle,
    store: State<'_, CertificateStoreState>,
    ids: [String; 2],
    html: bool,
) -> Result<bool, String> {
    use tauri_plugin_dialog::DialogExt;
    if ids[0] == ids[1] {
        return Err("请选择两次不同的任务".into());
    }
    let contents = {
        let conn = store.open()?;
        let mut rows = vec![];
        for id in ids {
            let row: String = conn
                .query_row(
                    "SELECT summary FROM workflow_history WHERE id=?1",
                    [id],
                    |r| r.get(0),
                )
                .map_err(|_| "未找到任务")?;
            rows.push(serde_json::from_str(&row).map_err(|_| "记录损坏")?);
        }
        comparison(&rows, html)?
    };
    tokio::task::spawn_blocking(move || {
        use std::io::Write;
        let ext = if html { "html" } else { "json" };
        let Some(path) = app
            .dialog()
            .file()
            .add_filter(ext, &[ext])
            .set_file_name(format!("Shellsmith.{ext}"))
            .blocking_save_file()
        else {
            return Ok(false);
        };
        let path = path.into_path().map_err(|e| e.to_string())?;
        if !path
            .extension()
            .is_some_and(|s| s.eq_ignore_ascii_case(ext))
        {
            return Err("扩展名不匹配".into());
        }
        let mut file = tempfile::NamedTempFile::new_in(path.parent().ok_or("无效目录")?)
            .map_err(|e| e.to_string())?;
        file.write_all(contents.as_bytes())
            .map_err(|e| e.to_string())?;
        file.persist_noclobber(path)
            .map_err(|e| format!("导出失败，请指定新文件名 {e}"))?;
        Ok(true)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn 对比不泄漏路径且转义网页() {
        let rows = [
            json!({"input":"private","step":"</pre><script>"}),
            json!({"channel":"private"}),
        ];
        for html in [true, false] {
            let text = comparison(&rows, html).unwrap();
            assert!(!text.contains("private"));
            if html {
                assert!(!text.contains("<script>"));
            }
        }
    }
    #[test]
    fn 拒绝在项目中写入凭据() {
        let malformed = json!({"projects":[],"jobs":[],"apiKey":"private"});
        assert!(serde_json::from_value::<Workspace>(malformed).is_err());
        assert!(serde_json::from_str::<Workspace>(r#"{"projects":[],"jobs":[]}"#).is_ok());
    }
}
