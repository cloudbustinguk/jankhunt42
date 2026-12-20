const express = require("express"); const cp = require("child_process"); const app = express();
const base = { shell: true };
app.post("/x", (req, res) => { cp.spawn("ls", [req.body.dir], { ...base, cwd: "/tmp" }); });
