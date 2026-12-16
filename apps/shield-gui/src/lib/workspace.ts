import { invoke } from "@tauri-apps/api/core";
import { api, defaultRuntimeUi, type ApkCheckResult } from "./tauri";
import { joinPath, basename, dirname } from "./path";

export const blank = {
  project: "",
  channel: "",
  input: "",
  directory: "",
  certificate: "",
  byos: "",
  profile: "compat" as "compat" | "balanced" | "strict",
  prefixes: "",
  runtime_cert: "",
  local_bundle: false,
  delivery: false,
  identity: "",
};
export type Channel = typeof blank;
type State = "queued" | "running" | "interrupted" | "failed" | "succeeded" | "cancelled";
export type Job = {
  id: string;
  config: Channel;
  output: string;
  digest: string;
  credential: string;
  status: State;
  parent: string | null;
  roots: string[];
  bytes: number;
};
export type Workspace = { projects: Channel[]; jobs: Job[] };
type Library = {
  name: string;
  abi: string;
  size: number;
  needed: string[];
  unresolved: string[];
  elf_16k: boolean;
  zip_16k: boolean | null;
};
type Artifact = {
  bytes: number | null;
  dex: number;
  resources: number;
  frameworks: string[];
  libraries: Library[];
  modules: Record<string, number>;
  metrics: Record<string, number> | null;
  sha256: string | null;
};
export type Analysis = {
  artifact: Artifact;
  identity: string;
  blocked: boolean;
  checks: string[];
  apk?: ApkCheckResult;
  signed: boolean | null;
};
export const bundle = (path: string) => /\.aab$/i.test(path);
export function recover(data: Workspace): Workspace {
  return {
    ...data,
    jobs: data.jobs.map((j) =>
      j.status === "running" || (j.status === "queued" && !j.roots?.length) ? { ...j, status: "interrupted" } : j,
    ),
  };
}
export function upsert(projects: Channel[], c: Channel) {
  const match = projects.find(
    (p) => p.project === c.project && p.channel === c.channel && bundle(p.input) === bundle(c.input),
  );
  if (match && match.identity !== c.identity) throw Error("包名与已保存渠道不同，请新建渠道");
  return [c, ...projects.filter((p) => p !== match)];
}
export async function analyze(path: string, cert?: string, directory = false): Promise<Analysis> {
  const artifact = await invoke<Artifact>("inspect_artifact", { path });
  const report: Analysis = { artifact, identity: "", blocked: false, checks: [], signed: null };
  if (directory || /\.so$/i.test(path)) return report;
  if (bundle(path)) {
    const info = await api.checkAab(path);
    report.identity = info.application_id ?? "";
    report.blocked = !info.has_base || !info.has_bundle_config || info.bundletool !== "validated";
    report.checks = [
      "bundletool · " + info.bundletool,
      "Dynamic Feature · " + (info.dynamic_feature_modules.join(", ") || "—"),
      info.module_processing,
    ];
  } else {
    const info = await api.checkApk(path, "standard", cert || null);
    report.apk = info;
    const signature = info.checks.find((check) => ["signature", "unsigned"].includes(check.code));
    report.signed = signature ? signature.code === "signature" : null;
    report.identity = info.facts.application_id ?? "";
    report.blocked = info.verdict === "blocked";
    report.checks = [
      "SDK · " + (info.facts.min_sdk ?? "?") + " → " + (info.facts.target_sdk ?? "?"),
      "ABI · " + (info.facts.native_abis.join(", ") || "—"),
    ];
    if (info.error) report.checks.push(info.error);
  }
  if (bundle(path)) report.signed = await invoke<boolean>("verify_aab_signature", { path }).catch(() => null);
  return report;
}
const stamp = (c: Channel) => invoke<string>("credential_stamp", { id: c.certificate, byos: c.byos });
export function validate(c: Channel, info: Analysis) {
  if (info.blocked || !info.artifact.sha256 || !info.identity) throw Error("预检未通过或无法确定应用标识");
  if (c.identity && c.identity !== info.identity) throw Error("应用标识已变化");
  if (!c.project.trim() || !c.channel.trim() || !c.directory || !c.certificate)
    throw Error("请填写项目、渠道、目录和证书");
  if (bundle(c.input) && !c.local_bundle && !/^[a-f\d]{64}$/i.test(c.runtime_cert))
    throw Error("请填写最终签名证书 SHA-256 或明确选择本地测试");
  return { ...c, project: c.project.trim(), channel: c.channel.trim(), identity: info.identity };
}
export type Package = {
  root: string;
  input: string;
  channel: string;
  bytes: number;
  digest: string;
  filename: string;
};
export type Scan = { files: Package[]; skipped: string[]; roots: string[]; directory: string; limit: number };
export const scanPackages = (paths: string[], recursive = true) =>
  invoke<Scan>("scan_batch", { paths, recursive });

export async function pool<T>(
  items: readonly T[],
  limit: number,
  work: (item: T, index: number) => Promise<void>,
  stop = () => false,
) {
  let index = 0;
  const size = Math.min(items.length, 4, Math.max(1, Math.floor(limit) || 1));
  async function worker() {
    while (!stop() && index < items.length) {
      const i = index++;
      await work(items[i], i);
    }
  }
  const results = await Promise.allSettled(Array.from({ length: size }, worker));
  for (const result of results) if (result.status === "rejected") throw result.reason;
}
export async function prepare(c: Channel, file: Package, parent: string | null): Promise<Job> {
  if (!c.certificate || !c.project.trim() || !c.channel.trim()) throw Error("请确认项目、渠道和签名证书");
  const info = await analyze(c.input, c.certificate);
  const config = validate(c, info);
  if (info.artifact.sha256 !== file.digest || c.input !== file.input) throw Error("原包已改变，请重新导入");
  const credential = await stamp(config);
  return {
    id: "batch-" + crypto.randomUUID(),
    config,
    output: file.filename,
    roots: [file.root],
    bytes: file.bytes,
    digest: file.digest,
    credential,
    status: "queued",
    parent,
  };
}
export async function allocate(jobs: Job[]) {
  const directory = await invoke<string>("allocate_batch", {
    roots: [...new Set(jobs.flatMap((j) => j.roots))],
    directory: jobs[0].config.directory,
    bytes: jobs.reduce((n, j) => n + j.bytes, 0),
  });
  return jobs.map((j) => ({ ...j, output: joinPath(directory, j.output) }));
}
export async function reportBatch(jobs: Job[]) {
  const directory = dirname(jobs[0].output);
  const rows = jobs.map((j) => ({
    project: j.config.project,
    channel: j.config.channel,
    input: basename(j.config.input),
    output: basename(j.output),
    status: j.status,
  }));
  return invoke("batch_report", { roots: [...new Set(jobs.flatMap((j) => j.roots))], directory, rows });
}
export function verifySnapshot(job: Job, info: Analysis, credential: string, exists: boolean) {
  validate(job.config, info);
  if (info.artifact.sha256 !== job.digest || credential !== job.credential || exists)
    throw Error("输入、证书或授权已变化，或输出已存在，请重新入队");
}
export async function execute(job: Job, cancelled: () => boolean, roots: string[]) {
  const { config: c, id, output } = job;
  const [info, key, exists] = await Promise.all([
    analyze(c.input, c.certificate),
    stamp(c),
    api.checkFileExists(output),
    invoke("check_batch_output", { roots, output }),
  ]);
  verifySnapshot(job, info, key, exists);
  if (cancelled()) return "cancelled" as const;
  const prefixes = c.prefixes.split(/[\s,]+/).filter(Boolean);
  if (bundle(c.input))
    return api.protectAab({
      taskId: id,
      input: c.input,
      output,
      certificateId: c.certificate,
      runtimeCertSha256: c.local_bundle ? null : c.runtime_cert,
      allowUploadCertBinding: c.local_bundle,
      playDeliveryAdapter: c.delivery,
      environmentPolicy: "compatible",
      protectionProfile: c.profile,
      aiResistance: "balanced",
      xopTrueVmpPrefixes: prefixes,
      runtimeUi: defaultRuntimeUi,
      byosProfileId: c.byos || null,
    });
  return api.protectApk(
    id,
    c.input,
    output,
    "standard",
    "compatible",
    c.profile,
    "balanced",
    null,
    prefixes,
    output,
    c.certificate,
    [],
    null,
    defaultRuntimeUi,
    null,
    null,
    c.byos || null,
  );
}
