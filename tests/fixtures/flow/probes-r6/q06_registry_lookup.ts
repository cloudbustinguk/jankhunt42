import { Hono } from "hono"; import { execSync } from "child_process"; import { tmpdir } from "os"; import { join } from "path";
const REGISTRY: Record<string, { repo: string; branch: string }> = { alpha: { repo: "o/alpha", branch: "main" }, beta: { repo: "o/beta", branch: "v2" } };
const app = new Hono();
app.post("/entries/:id", async (c) => {
  const entryId = c.req.param("id");
  const entry = REGISTRY[entryId];
  if (!entry) return c.json({ error: "unknown entry" }, 404);
  const tmp = join(tmpdir(), `entry-${entryId}-${Date.now()}`);
  execSync(`git clone --depth 1 --branch ${entry.branch} https://example.test/${entry.repo}.git "${tmp}"`);   // want: sanitised (medium): the id is a key of a fixed table or an Object.prototype name
  return c.json({ ok: true });
});
