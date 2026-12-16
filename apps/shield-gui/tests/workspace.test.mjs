import assert from "node:assert/strict";
import { after, test } from "node:test";
import { createServer } from "vite";
const server = await createServer({
  server: { middlewareMode: true },
  appType: "custom",
});
after(() => server.close());
const { blank, upsert, recover, validate, verifySnapshot } =
  await server.ssrLoadModule("/src/lib/workspace.ts");
const config = {
  ...blank,
  input: "demo.apk",
  certificate: "test",
  directory: "out",
  project: "P",
  channel: "internal",
  identity: "app.demo",
};
const info = {
  identity: config.identity,
  blocked: false,
  artifact: { sha256: "abc" },
};
test("恢复时只将执行中的项目转为中断，不修改快照", () => {
  const jobs = ["queued", "running", "succeeded", "cancelled", "failed"].map(
    (status) => ({ status }),
  );
  assert.deepEqual(
    recover({ jobs, projects: [] }).jobs.map((j) => j.status),
    ["queued", "interrupted", "succeeded", "cancelled", "failed"],
  );
  assert.equal(jobs[1].status, "running");
});
test("同一应用的渠道隔离，拒绝同名渠道换包", () => {
  const projects = upsert([config], { ...config, channel: "play" });
  assert.equal(projects.length, 2);
  assert.throws(() => upsert(projects, { ...config, identity: "app.other" }));
  assert.equal(upsert(projects, { ...config, profile: "strict" }).length, 2);
});
test("输入、签名配置、服务凭据或目标变化时停止任务", () => {
  const job = { config, digest: "abc", credential: "original" };
  verifySnapshot(job, info, "original", false);
  assert.throws(() => verifySnapshot(job, info, "changed", false));
  assert.throws(() => verifySnapshot(job, info, "original", true));
  for (const change of [
    { blocked: true },
    { identity: "other" },
    { artifact: { sha256: "new" } },
  ]) {
    assert.throws(() =>
      verifySnapshot(job, { ...info, ...change }, "original", false),
    );
  }
});
test("分发包要求指定最终证书，本地验证需要明确选择", () => {
  const c = { ...config, input: "demo.aab" };
  assert.throws(() => validate(c, info));
  assert.equal(validate({ ...c, local_bundle: true }, info).local_bundle, true);
  assert.equal(
    validate({ ...c, runtime_cert: "f".repeat(64) }, info).local_bundle,
    false,
  );
});
