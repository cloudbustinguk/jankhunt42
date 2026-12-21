const express = require("express"); const cp = require("child_process"); const app = express();
function opts() { return { shell: true }; }
app.post("/x", (req, res) => { cp.execFile("ls", [req.body.dir], opts()); });
