import { PreflightSummary } from "@/components/app/preflight-summary";
import { useEffect, useRef, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { AppButton, SelectInput, TextInput } from "@/components/app/common";
import { api, onTauriEvent, openDirectoryDialog, openFileDialog, type TaskSnapshot } from "@/lib/tauri";
import { basename, dirname, fileStem } from "@/lib/path";
import { notifyError, notifySuccess } from "@/lib/notify";
import {
  analyze,
  blank,
  bundle,
  execute,
  prepare,
  recover,
  upsert,
  validate,
  type Analysis,
  type Workspace,
  type Channel,
  type Job,
} from "@/lib/workspace";
import { WorkspaceHistory } from "./workspace-history";
import type { Locale } from "@/lib/i18n";

type Choice = { id: string; name: string };
const card = "space-y-4 rounded-2xl border bg-card p-5 shadow-sm";
const line = "flex flex-wrap items-center gap-2";
function Inspection({ info, en }: { info: Analysis; en: boolean }) {
  const a = info.artifact;
  return (
    <div className={card}>
      <strong className="break-all">
        {info.identity || "ELF"} · {a.frameworks.join(", ") || (en ? "No framework signal" : "未发现框架特征")}
      </strong>
      <div className="grid grid-cols-2 gap-3 md:grid-cols-4">
        {[
          ["DEX", a.dex],
          ["SO", a.libraries.length],
          [en ? "Resources" : "资源项", a.resources],
          [en ? "Signature" : "签名验证", info.signed == null ? "—" : info.signed ? "✓" : "×"],
        ].map(([label, v]) => (
          <div key={label} className="rounded-xl bg-muted/60 p-3 text-xs text-muted-foreground">
            {label}
            <div className="mt-1 text-xl font-semibold text-foreground">{v}</div>
          </div>
        ))}
      </div>
      {info.apk && <PreflightSummary locale={en ? "en" : "zh"} loading={false} report={info.apk} />}
      {info.checks.map((c, i) => (
        <p
          key={i}
          className={
            /blocked|warning/.test(c) ? "break-all text-destructive" : "break-all text-xs text-muted-foreground"
          }
        >
          {c}
        </p>
      ))}
      {Object.entries(a.modules).map(([module, n]) => (
        <p key={module} className="break-all">
          {module} · {n} assets
        </p>
      ))}
      {a.metrics && Object.keys(a.metrics).length > 0 && (
        <div className="grid gap-2 text-xs sm:grid-cols-2">
          {Object.entries(a.metrics).map(([k, v]) => (
            <span key={k}>
              {k} · {Number(v.toFixed(2))}
            </span>
          ))}
        </div>
      )}
      {a.sha256 && a.metrics?.method_coverage_percent == null && (
        <p className="text-xs text-muted-foreground">
          {en ? "No method coverage measurement" : "没有可用的方法覆盖率读数"}
        </p>
      )}
      {a.sha256 && <p className="break-all font-mono text-xs text-muted-foreground">SHA-256 · {a.sha256}</p>}
      {a.libraries.length > 0 && (
        <div className="max-h-80 divide-y overflow-auto text-xs">
          <p className="pb-2">
            {en
              ? "16 KB · ZIP applies to uncompressed APK entries only. Verify external dependencies on the target."
              : "16 KB 对齐 · ZIP 仅检查 APK 内未压缩库。待确认依赖需结合设备系统库判断。"}
          </p>
          {a.libraries.map((l, i) => (
            <details key={i} className="break-all py-2">
              <summary className="cursor-pointer">
                {l.abi} · {basename(l.name)} · ELF {l.elf_16k ? "✓" : "×"} · ZIP{" "}
                {l.zip_16k == null ? "—" : l.zip_16k ? "✓" : "×"}{" "}
                {l.unresolved.length > 0 && "⚠ " + l.unresolved.length}
              </summary>
              {l.name} · {l.size} B<p>DT_NEEDED · {l.needed.join(", ") || "—"}</p>
              {l.unresolved.length > 0 && (
                <p>
                  {en ? "Check" : "待确认"} · {l.unresolved.join(", ")}
                </p>
              )}
            </details>
          ))}
        </div>
      )}
    </div>
  );
}
export function WorkspacePage({ active, locale }: { active: boolean; locale: Locale }) {
  const en = locale === "en";
  const t = (zh: string, english: string) => (en ? english : zh);
  const [tab, setTab] = useState(0);
  const [c, set] = useState<Channel>(blank);
  const [data, render] = useState<Workspace>({ jobs: [], projects: [] });
  const current = useRef(data);
  const [ready, setReady] = useState(false);
  const [busy, setBusy] = useState(false);
  const [running, setRunning] = useState(false);
  const paused = useRef(true);
  const cancel = useRef("");
  const [pausing, setPausing] = useState(false);
  const [certs, setCerts] = useState<Choice[]>([]);
  const [profiles, setProfiles] = useState<Choice[]>([]);
  const [step, setStep] = useState("");
  const [revision, refresh] = useState(0);
  const [info, show] = useState<Analysis | null>(null);
  const [source, setSource] = useState("");
  const [details, setDetails] = useState<Record<string, string>>({});
  const writes = useRef(Promise.resolve());
  const save = (update: (v: Workspace) => Workspace) => {
    const next = writes.current.then(async () => {
      const data = update(current.current);
      await invoke("save_workspace", { data });
      current.current = data;
      render(data);
    });
    writes.current = next.catch(() => {
      paused.current = true;
      setReady(false);
    });
    return next;
  };
  useEffect(() => {
    let mounted = true;
    invoke<Workspace>("load_workspace")
      .then((data) => {
        if (!mounted) return;
        current.current = recover(data);
        render(current.current);
        setReady(true);
      })
      .catch((e) => notifyError(String(e)));
    const events = [
      onTauriEvent<TaskSnapshot>("task-state", (s) => {
        if (current.current.jobs.some((j) => j.id === s.task_id)) setStep(s.current_step);
        if (s.status !== "running") refresh((x) => x + 1);
      }),
      onTauriEvent("history-write-error", () => notifyError("任务记录写入失败")),
    ];
    return () => {
      mounted = false;
      for (const event of events) void event.then((stop) => stop());
    };
  }, []);
  useEffect(() => {
    if (!active) return;
    let mounted = true;
    Promise.all([api.listCertificates(), api.listByosProfiles()])
      .then(([certs, p]) => {
        if (mounted) {
          setCerts(certs.map(({ id, name }) => ({ id, name })));
          setProfiles(p.profiles);
        }
      })
      .catch((e) => notifyError(String(e)));
    return () => {
      mounted = false;
    };
  }, [active]);
  const update = (patch: Partial<Channel>) => {
    set({ ...c, ...patch });
    show(null);
  };
  async function action(fn: () => Promise<void>) {
    setBusy(true);
    try {
      await fn();
    } catch (e) {
      notifyError(String(e));
    } finally {
      setBusy(false);
    }
  }
  async function inspect(path: string, dir = false) {
    show(null);
    setSource(path);
    const result = await analyze(path, dir || tab === 2 ? undefined : c.certificate, dir);
    show(result);
    return result;
  }
  async function submit(add: boolean, retry?: Job) {
    const config = retry?.config ?? c;
    const result = retry ? await analyze(config.input, config.certificate) : await inspect(config.input);
    const channel = validate(config, result);
    const job = add ? await prepare(channel, result, retry?.id ?? null) : null;
    const projects = retry ? current.current.projects : upsert(current.current.projects, channel);
    await save((v) => ({ projects, jobs: job ? [...v.jobs, job] : v.jobs }));
    if (!retry) set(channel);
    notifySuccess(add ? t("已加入队列", "Queued") : t("渠道已保存", "Channel saved"));
  }
  function mark(id: string, status: Job["status"]) {
    return save((v) => ({ ...v, jobs: v.jobs.map((j) => (j.id === id ? { ...j, status } : j)) }));
  }
  async function start() {
    if (!paused.current || running) return;
    paused.current = false;
    setRunning(true);
    setPausing(false);
    try {
      while (!paused.current) {
        await writes.current;
        const job = current.current.jobs.find((j) => j.status === "queued");
        if (!job || paused.current) break;
        setStep("");
        cancel.current = "";
        await mark(job.id, "running");
        let state: Job["status"];
        try {
          state = await execute(job, () => cancel.current === job.id);
        } catch (e) {
          state = "failed";
          setDetails((v) => ({ ...v, [job.id]: String(e) }));
        }
        await mark(job.id, state);
      }
    } catch (e) {
      notifyError(String(e));
    } finally {
      paused.current = true;
      setRunning(false);
      setPausing(false);
    }
  }
  async function stop(j: Job) {
    if (j.status === "queued") {
      await save((v) => ({
        ...v,
        jobs: v.jobs.map((a) => (a.id === j.id && a.status === "queued" ? { ...a, status: "cancelled" } : a)),
      }));
      return;
    }
    cancel.current = j.id;
    await api
      .cancelProtect(j.id)
      .catch(() =>
        notifyError(t("已请求取消，请等待实际结果", "Cancellation requested. Check the final status.")),
      );
  }
  const count = data.jobs.filter((j) => j.status === "queued").length;
  const fields = (key: "project" | "channel" | "prefixes" | "runtime_cert", label: string, placeholder = "") => (
    <label className="grid gap-2">
      {label}
      <TextInput value={c[key]} placeholder={placeholder} onChange={(e) => update({ [key]: e.target.value })} />
    </label>
  );
  const state = {
    queued: t("等待", "Queued"),
    running: t("执行中", "Running"),
    succeeded: t("已完成", "Completed"),
    failed: t("失败", "Failed"),
    cancelled: t("已取消", "Cancelled"),
    interrupted: t("上次中断", "Interrupted"),
  };
  return (
    <main hidden={!active} className="mx-auto max-w-6xl space-y-5 p-6 text-sm sm:p-8 lg:p-10">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h1 className="text-2xl font-semibold">{t("工作台", "Workspace")}</h1>
        <span className="rounded-full bg-muted px-3 py-1 text-xs">
          {data.projects.length} {t("个渠道", "channels")} · {count} {t("个等待", "queued")}
        </span>
      </div>
      <div className="inline-flex rounded-xl border bg-muted/40 p-1">
        {[t("项目与队列", "Projects & queue"), t("历史对比", "Compare runs"), t("产物分析", "Inspect")].map(
          (label, i) => (
            <button
              key={label}
              disabled={busy}
              aria-pressed={i === tab}
              className="rounded-lg px-4 py-2 aria-pressed:bg-background aria-pressed:shadow-sm"
              onClick={() => {
                setTab(i);
                show(null);
              }}
            >
              {label}
            </button>
          ),
        )}
      </div>
      {tab === 0 && (
        <div className="grid items-start gap-5 lg:grid-cols-2">
          <div className="min-w-0 space-y-4">
            <fieldset disabled={!ready || busy} className={card}>
              <label className="grid gap-2">
                {t("已保存配置", "Saved channels")}
                <SelectInput
                  value={data.projects.indexOf(c)}
                  onChange={(e) => {
                    set(data.projects[Number(e.target.value)] ?? blank);
                    show(null);
                  }}
                >
                  <option value={-1}>{t("新建或编辑", "New or editing")}</option>
                  {data.projects.map((p, i) => (
                    <option key={i} value={i}>
                      {p.project} / {p.channel}
                    </option>
                  ))}
                </SelectInput>
              </label>
              <div className="grid grid-cols-2 gap-3">
                {fields("project", t("项目", "Project"))}
                {fields("channel", t("渠道", "Channel"))}
              </div>
              <div className={line}>
                <AppButton
                  size="sm"
                  variant="secondary"
                  onClick={() =>
                    void action(async () => {
                      const input = await openFileDialog("APK / AAB", ["apk", "aab"]);
                      if (input)
                        update({
                          input,
                          project: c.project || fileStem(input),
                          directory: c.directory || dirname(input),
                          local_bundle: false,
                          delivery: false,
                          byos: "",
                        });
                    })
                  }
                >
                  {t("选择应用", "Choose app")}
                </AppButton>
                <span className="break-all" title={c.input}>
                  {basename(c.input) || "APK / AAB"}
                </span>
              </div>
              <div className={line}>
                <AppButton
                  size="sm"
                  variant="secondary"
                  onClick={() =>
                    void action(async () => {
                      const directory = await openDirectoryDialog(c.directory);
                      if (directory) update({ directory });
                    })
                  }
                >
                  {t("输出目录", "Output folder")}
                </AppButton>
                <small className="break-all">{c.directory}</small>
              </div>
              <div className="grid grid-cols-2 gap-3">
                <label className="grid gap-2">
                  {t("签名证书", "Certificate")}
                  <SelectInput value={c.certificate} onChange={(e) => update({ certificate: e.target.value })}>
                    <option value="">{t("请选择", "Select")}</option>
                    {certs.map((p) => (
                      <option value={p.id} key={p.id}>
                        {p.name}
                      </option>
                    ))}
                  </SelectInput>
                </label>
                <label className="grid gap-2">
                  {t("保护档位", "Profile")}
                  <SelectInput
                    value={c.profile}
                    onChange={(e) => update({ profile: e.target.value as Channel["profile"] })}
                  >
                    {["compat", "balanced", "strict"].map((p) => (
                      <option key={p}>{p}</option>
                    ))}
                  </SelectInput>
                </label>
              </div>
              {fields("prefixes", t("方法范围（可选）", "Method prefixes (optional)"), "Lcom/example/")}
              {bundle(c.input) ? (
                <>
                  <label className={line}>
                    <input
                      type="checkbox"
                      checked={c.local_bundle}
                      onChange={(e) => update({ local_bundle: e.target.checked })}
                    />
                    {t("仅本地测试，绑定上传证书", "Local testing with upload certificate")}
                  </label>
                  {!c.local_bundle && fields("runtime_cert", t("分发签名 SHA-256", "Distribution SHA-256"))}
                  <label className={line}>
                    <input
                      type="checkbox"
                      checked={c.delivery}
                      onChange={(e) => update({ delivery: e.target.checked })}
                    />
                    Play Delivery
                  </label>
                </>
              ) : (
                <label className="grid gap-2">
                  BYOS
                  <SelectInput value={c.byos} onChange={(e) => update({ byos: e.target.value })}>
                    <option value="">{t("离线", "Offline")}</option>
                    {profiles.map((p) => (
                      <option value={p.id} key={p.id}>
                        {p.name}
                      </option>
                    ))}
                  </SelectInput>
                </label>
              )}
              <div className={line}>
                <AppButton
                  size="sm"
                  variant="secondary"
                  disabled={!c.input}
                  onClick={() =>
                    void action(async () => {
                      await inspect(c.input);
                    })
                  }
                >
                  {t("预检", "Check")}
                </AppButton>
                {[false, true].map((add) => (
                  <AppButton
                    key={String(add)}
                    size="sm"
                    disabled={!c.input || !c.certificate}
                    variant={add ? "primary" : "secondary"}
                    onClick={() => void action(() => submit(add))}
                  >
                    {add ? t("保存并入队", "Save & queue") : t("保存渠道", "Save")}
                  </AppButton>
                ))}
              </div>
              {busy && <p role="status">{t("正在处理…", "Working…")}</p>}
            </fieldset>
            {info && <Inspection info={info} en={en} />}
          </div>
          <section className={card}>
            <div className={line}>
              <strong className="mr-auto">{t("批量加固", "Batch")}</strong>
              <AppButton
                size="sm"
                disabled={!ready || pausing || (!running && !count)}
                onClick={() => {
                  if (running) {
                    paused.current = true;
                    setPausing(true);
                  } else void start();
                }}
              >
                {running ? t("完成当前项后暂停", "Pause after current") : t("运行队列", "Run queue")}
              </AppButton>
            </div>
            <p className="text-xs text-muted-foreground">
              {t(
                "逐个处理，重启后需手动继续。中断项请先核对产物，再重试。",
                "Sequential runs. Resume manually after restart. Check interrupted outputs before retry.",
              )}
            </p>
            {!data.jobs.length && (
              <p className="rounded-xl border border-dashed p-6 text-center text-muted-foreground">
                {t("选择应用和证书，保存到队列", "Choose an app and certificate to queue a run")}
              </p>
            )}
            {data.jobs.map((j) => (
              <div key={j.id} className="space-y-2 border-t pt-3">
                <div className={line}>
                  <strong className="mr-auto break-all">
                    {j.config.project} / {j.config.channel}
                  </strong>
                  <span className={j.status === "failed" ? "text-destructive" : "text-muted-foreground"}>
                    {state[j.status]}
                  </span>
                </div>
                <p className="break-all text-xs text-muted-foreground" title={j.output}>
                  {basename(j.output)}
                </p>
                {j.status === "running" && (
                  <p role="status" className="text-xs text-primary">
                    {step || t("复核输入与证书", "Checking input and certificate")}
                  </p>
                )}
                {details[j.id] && <p className="break-all text-xs text-destructive">{details[j.id]}</p>}
                {["queued", "running"].includes(j.status) ? (
                  <button onClick={() => void stop(j).catch((e) => notifyError(String(e)))}>
                    {t("取消", "Cancel")}
                  </button>
                ) : j.status === "succeeded" ? (
                  <button onClick={() => void api.showInFolder(j.output).catch((e) => notifyError(String(e)))}>
                    {t("定位产物", "Reveal")}
                  </button>
                ) : (
                  <button disabled={busy || !ready} onClick={() => void action(() => submit(true, j))}>
                    {t("重新预检并重试", "Recheck & retry")}
                  </button>
                )}
              </div>
            ))}
          </section>
        </div>
      )}
      {tab === 1 && <WorkspaceHistory en={en} revision={revision} />}
      {tab === 2 && (
        <>
          <div className={line}>
            {[false, true].map((dir) => (
              <AppButton
                key={String(dir)}
                disabled={busy}
                size="sm"
                onClick={() =>
                  void action(async () => {
                    const path = dir
                      ? await openDirectoryDialog()
                      : await openFileDialog("SO / APK / AAB", ["so", "apk", "aab"]);
                    if (path) await inspect(path, dir);
                  })
                }
              >
                {dir ? t("分析库目录", "Library folder") : "SO / APK / AAB"}
              </AppButton>
            ))}
            <span className="break-all">{busy ? t("分析中…", "Analyzing…") : basename(source)}</span>
          </div>
          {info && <Inspection info={info} en={en} />}
        </>
      )}
    </main>
  );
}
