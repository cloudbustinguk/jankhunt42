const express = require("express"); const cp = require("child_process"); const app = express();
app.post("/x", (req, res) => { cp.fork("worker.js", [], { execArgv: ["-e", req.body.code] }); });
