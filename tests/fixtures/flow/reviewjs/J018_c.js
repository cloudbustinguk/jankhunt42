const express = require("express"); const cp = require("child_process"); const app = express();
app.post("/x", (req, res) => { cp.spawn("find", [".", "-exec", "sh", "-c", req.body.prog, ";"]); cp.spawn("xargs", [req.body.pkg]); cp.spawn("node", ["-e", req.body.code]); });
