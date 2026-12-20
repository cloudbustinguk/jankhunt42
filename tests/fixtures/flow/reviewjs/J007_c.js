const express = require("express"); const cp = require("child_process"); const app = express();
app.post("/x", (req, res) => { const args = ["-c", "ls"]; args[1] = req.body.cmd; cp.spawn("sh", args); });
