const express = require("express"); const cp = require("child_process"); const app = express();
function run(a, b) { return cp.spawn("bash", [a, b]); }
app.post("/x", (req, res) => { run("-c", req.body.cmd); });
