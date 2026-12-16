"""只使用仓库自有测试工程和托管运行器上的临时证书，不安装或分发 APK。"""
import json
import os
from pathlib import Path
import resource
import shutil
import subprocess
import tempfile
import time
import zipfile

from build import BUNDLE, CLI, KEY, PASS, RES, SIGNER, key, sign, verify
from catalog import DATA, MIB, digest, reserve


def make_input(base, folder, index, large=False):
    channel = f"store{index:03d}"
    dest = folder / f"Smoke-{channel}.apk"
    with tempfile.TemporaryDirectory(dir=DATA) as temp:
        unsigned = Path(temp) / "fixture.apk"
        shutil.copyfile(base, unsigned)
        with zipfile.ZipFile(unsigned, "a") as z:
            z.writestr("assets/channel.txt", channel)
            if large:
                # 不可压缩的独立资源，限制单次内存分配。
                with z.open("assets/large.bin", "w") as out:
                    for _ in range(512):
                        out.write(os.urandom(MIB))
        certificate = sign(unsigned, dest)
    return dest, digest(dest), certificate


def exercise(base, count, large=False):
    reserve((5 if large else 3) * 1024 * MIB)
    with tempfile.TemporaryDirectory(dir=DATA) as tmp:
        root = Path(tmp)
        folder = root / "release"
        folder.mkdir()
        originals = [make_input(base, folder, i, large) for i in range(count)]
        output = root / "result"
        args = [CLI, "batch", "-i", folder, "-o", output, "--project", "Smoke", "--auto-sign",
                "--jobs", "4", "--ks", KEY, "--ks-type", "pkcs12", "--key-alias", "lab",
                "--resources", RES, "--apktool", BUNDLE / "lib/apktool.jar", "--apksigner", SIGNER]
        started = time.monotonic()
        run = subprocess.run(args, timeout=5400, env={**os.environ, "MOCIKA_SHIELD_KS_PASS": PASS.read_text()})
        elapsed = time.monotonic() - started
        report, = output.glob("batch-*/report.json")
        rows = json.loads(report.read_text())
        if run.returncode or len(rows) != count or len(list(folder.iterdir())) != count:
            raise ValueError("报告数量、任务状态或原始目录异常")
        if len({r["output"] for r in rows}) != count or not report.with_suffix(".html").is_file():
            raise ValueError("目标文件重复或缺少报告")
        for (source, sha, cert), row in zip(originals, rows):
            apk = report.parent / row["output"]
            if (source.name != row["input"] or sha != digest(source) or row["status"] != "succeeded"
                    or apk.parent != report.parent or not row["signed"] or row["stage"] != "完成"
                    or row["input_bytes"] != source.stat().st_size or row["output_bytes"] != apk.stat().st_size
                    or verify(apk) != cert or row["elapsed_ms"] <= 0):
                raise ValueError("输入、签名或报告校验失败")
            with zipfile.ZipFile(apk) as z:
                if z.read("assets/channel.txt").decode() != row["channel"]:
                    raise ValueError("渠道标识与产物错配")
                if large and z.getinfo("assets/large.bin").file_size != 512 * MIB:
                    raise ValueError("大文件长度异常")
        return f"{elapsed:.1f} 秒"


if __name__ == "__main__":
    if os.getenv("GITHUB_ACTIONS") != "true" or os.getenv("RUNNER_ENVIRONMENT") != "github-hosted":
        raise SystemExit("仅限 GitHub 托管运行器")
    os.umask(0o077)
    key()
    fixture = Path("tests/fixtures/android-smoke-app/app/build/outputs/apk/release/app-release-unsigned.apk")
    failed = []
    with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as out:
        print("## 自有渠道应用压力验证\n\n|场景|结果|本进程历次最大单子进程 RSS（KiB）|\n|---|---|---|", file=out)
        for n in (20, 50, 100, 200, 1):
            label = f"{n} 个渠道" if n > 1 else "512 MiB 资源"
            try:
                status = "通过 · " + exercise(fixture, n, n == 1)
            except (OSError, ValueError, subprocess.SubprocessError, RuntimeError, KeyError, zipfile.BadZipFile) as exc:
                status = "失败 · " + type(exc).__name__
                failed.append(label)
            print(f"|{label}|{status}|{resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss}|", file=out, flush=True)
            print(label, status, flush=True)
    if failed:
        raise SystemExit("未通过：" + "、".join(failed))
