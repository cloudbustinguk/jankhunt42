const express = require("express"); const cp = require("child_process"); const app = express();
app.post("/x", (req, res) => { const opts = { shell: true }; const more = { ...opts }; cp.spawn("ls", [req.body.dir], opts); });
