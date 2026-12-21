import express from "express"; import { spawnSync } from "child_process"; import { load } from "./contracts";
const app = express();
app.get("/r", (req, res) => {
  const runtime = String(req.query.runtime);
  const contracts = load();
  const contract = contracts[runtime] || { runtime, available: false, command: null };
  const r = spawnSync(contract.command || "tool", ["login", "status"]);   // want: unknown (command is null or from load())
  res.json({ ok: r.status === 0 });
});
