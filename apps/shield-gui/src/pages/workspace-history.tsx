import { useEffect, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { AppButton } from "@/components/app/common";
import { basename } from "@/lib/path";
import { notifyError, notifySuccess } from "@/lib/notify";
import { api } from "@/lib/tauri";

type Row = {
  id: string;
  project?: string;
  profile?: string;
  channel?: string;
  kind: string;
  input: string;
  output: string;
  elapsed: number;
  started: number;
  status: string;
  step: string;
  signed: boolean;
  before: number | null;
  after: number | null;
  stages: Record<string, number>;
  reason?: string;
  failure?: { reasons: Record<string, number> };
  artifact?: {
    metrics?: Record<string, number>;
    sha256: string;
    resources: number;
    libraries: number;
    elf_issues: number;
    zip_issues: number;
    unresolved: number;
    dex: number;
  };
};
export function WorkspaceHistory({ en, revision }: { en: boolean; revision: number }) {
  const [offset, setOffset] = useState(0);
  const [rows, setRows] = useState<Row[]>([]);
  const [selected, setSelected] = useState<Row[]>([]);
  const [filter, setFilter] = useState("");
  useEffect(() => {
    let alive = true;
    invoke<Row[]>("history_page", { offset })
      .then((data) => {
        if (alive) setRows(data);
      })
      .catch((e) => notifyError(String(e)));
    return () => {
      alive = false;
    };
  }, [offset, revision]);
  async function download(html: boolean) {
    try {
      if (await invoke("export_comparison", { ids: selected.map((r) => r.id), html }))
        notifySuccess(en ? "Saved" : "已导出");
    } catch (e) {
      notifyError(String(e));
    }
  }
  const fields: [string, (r: Row) => string | number | null | undefined][] = [
    [en ? "Run" : "任务", (r) => new Date(r.started).toLocaleString()],
    [en ? "Profile" : "保护档位", (r) => r.profile],
    [en ? "Status" : "结果", (r) => r.status + " · " + r.step],
    [en ? "Failure" : "失败原因", (r) => r.reason],
    [en ? "Elapsed" : "耗时 ms", (r) => r.elapsed],
    [en ? "Input B" : "输入 B", (r) => r.before],
    [en ? "Output B" : "产物 B", (r) => r.after],
    [en ? "Change B" : "变化 B", (r) => (r.after != null && r.before != null ? r.after - r.before : null)],
    [en ? "Signing completed" : "执行签名", (r) => (r.signed ? "✓" : "—")],
    ["DEX", (r) => r.artifact?.dex],
    ["SO", (r) => r.artifact?.libraries],
    [
      "ELF / ZIP · 16 KB ⚠",
      (r) => (r.artifact ? [r.artifact.elf_issues, r.artifact.zip_issues].join(" / ") : null),
    ],
    [en ? "Unresolved libraries" : "含待确认依赖的库", (r) => r.artifact?.unresolved],
    [en ? "Resources" : "资源", (r) => r.artifact?.resources],
    [
      en ? "Verified / selected" : "验证 / 选中方法",
      (r) =>
        r.artifact?.metrics
          ? [r.artifact.metrics.verified_methods ?? "—", r.artifact.metrics.selected_methods ?? "—"].join(" / ")
          : null,
    ],
    [en ? "Methods %" : "方法覆盖率 %", (r) => r.artifact?.metrics?.method_coverage_percent?.toFixed(2)],
    [en ? "Instructions %" : "指令覆盖率 %", (r) => r.artifact?.metrics?.instruction_coverage_percent?.toFixed(2)],
    [en ? "Required methods" : "必保方法", (r) => r.artifact?.metrics?.required_methods],
    [
      en ? "Required coverage %" : "必保覆盖率 %",
      (r) =>
        r.artifact?.metrics?.required_methods ? r.artifact.metrics.required_coverage_percent?.toFixed(2) : null,
    ],
    [
      en ? "Conversion success %" : "转换成功率 %",
      (r) => r.artifact?.metrics?.conversion_success_percent?.toFixed(2),
    ],
    [en ? "Skipped" : "跳过方法", (r) => r.artifact?.metrics?.skipped_methods],
    ["SHA-256", (r) => r.artifact?.sha256],
    ...Array.from(new Set(selected.flatMap((r) => Object.keys(r.stages)))).map(
      (key): [string, (r: Row) => number] => [key + " · ms", (r) => r.stages[key]],
    ),
  ];
  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center gap-2">
        <input
          value={filter}
          onChange={(e) => setFilter(e.target.value)}
          className="mr-auto rounded-lg border bg-background p-2"
          aria-label={en ? "Filter" : "筛选"}
          placeholder={en ? "Filter this page" : "按项目、渠道或文件筛选本页"}
        />
        {["HTML", "JSON"].map((format) => (
          <AppButton
            key={format}
            size="sm"
            variant="secondary"
            disabled={selected.length !== 2}
            onClick={() => void download(format === "HTML")}
          >
            {format}
          </AppButton>
        ))}
      </div>
      {selected.length > 0 && (
        <section className="rounded-xl border bg-card p-4">
          <div className="flex justify-between">
            <strong>
              {en ? "Run details" : "结果对比"} · {selected.length}/2
            </strong>
            <button onClick={() => setSelected([])}>{en ? "Clear selection" : "清空选择"}</button>
          </div>
          <table className="mt-2 w-full table-fixed text-left text-xs">
            <thead>
              <tr>
                <th>{en ? "Metric" : "指标"}</th>
                {selected.map((r) => (
                  <th className="break-all p-2" key={r.id}>
                    {basename(r.output) || r.kind}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {fields.map(([label, get]) => (
                <tr key={label} className="border-t">
                  <th className="p-2 font-normal text-muted-foreground">{label}</th>
                  {selected.map((r) => (
                    <td className="break-all p-2 tabular-nums" key={r.id}>
                      {get(r) ?? "—"}
                    </td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
          <p className="mt-2 text-xs text-muted-foreground">
            {en
              ? "Compare only equivalent scopes and environments. Dashes indicate unavailable measurements. Exports omit paths and project labels."
              : "选择范围或环境不同时不可直接比较。横线代表没有对应测量值。导出不含本地路径和项目名称。"}
          </p>
        </section>
      )}
      <p className="text-xs text-muted-foreground">
        {en
          ? "Select any two runs. First selection is the baseline."
          : "勾选两条记录对比，先选的作为基线。可跨页选择。"}
      </p>
      {rows
        .filter((r) =>
          [r.project, r.channel, basename(r.input)].join(" ").toLowerCase().includes(filter.toLowerCase()),
        )
        .map((r) => {
          const checked = selected.some((a) => a.id === r.id);
          return (
            <div key={r.id} className="flex items-center gap-4 rounded-xl border bg-card p-4">
              <label className="flex min-w-0 flex-1 cursor-pointer items-center gap-3">
                <input
                  type="checkbox"
                  checked={checked}
                  disabled={!checked && selected.length === 2}
                  onChange={() => setSelected(checked ? selected.filter((a) => a.id !== r.id) : [...selected, r])}
                />
                <span className="min-w-0 break-all">
                  {r.project && r.project + " / " + r.channel + " · "}
                  {basename(r.input)}
                  <small className="block text-muted-foreground">
                    {new Date(r.started).toLocaleString()} · {r.kind} · {r.elapsed} ms
                  </small>
                  {r.status === "failed" && (
                    <span className="block text-destructive">
                      {r.step} · {r.reason} {r.failure && JSON.stringify(r.failure.reasons)}
                    </span>
                  )}
                </span>
              </label>
              <span className={r.status === "failed" ? "text-destructive" : "text-muted-foreground"}>
                {r.status}
              </span>
              {r.status === "succeeded" && r.output && (
                <AppButton
                  size="sm"
                  variant="secondary"
                  onClick={() => void api.showInFolder(r.output).catch((e) => notifyError(String(e)))}
                >
                  {en ? "Reveal" : "定位"}
                </AppButton>
              )}
            </div>
          );
        })}
      {!rows.length && <p>{en ? "No history here yet." : "本页还没有任务记录。"}</p>}
      <div className="flex items-center gap-4">
        <button disabled={!offset} onClick={() => setOffset(offset - 50)}>
          {en ? "Previous" : "上一页"}
        </button>
        {offset / 50 + 1}
        <button disabled={rows.length < 50} onClick={() => setOffset(offset + 50)}>
          {en ? "Next" : "下一页"}
        </button>
      </div>
    </div>
  );
}
