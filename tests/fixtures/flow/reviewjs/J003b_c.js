const express = require("express"); const cp = require("child_process"); const app = express();
app.post("/x", (req, res) => { cp.spawn("ls", [req.body.dir], { shell: true, cwd: "/tmp" }); });
