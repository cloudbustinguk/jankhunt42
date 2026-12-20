const express = require("express"); const cp = require("child_process"); const app = express();
function run(args) { return cp.spawn("bash", args); }
app.post("/x", (req, res) => { run(["-c", req.body.cmd]); });
