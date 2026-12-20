const express = require("express"); const cp = require("child_process"); const app = express();
app.post("/x", (req, res) => { cp.spawn("find", [".", "-exec", req.body.prog, "{}", ";"]); cp.spawn("npx", [req.body.pkg]); cp.spawn("deno", ["eval", req.body.code]); });
