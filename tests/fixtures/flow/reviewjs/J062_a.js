const express = require("express"); const spawn = require("cross-spawn"); const execa = require("execa"); const app = express();
app.post("/x", (req, res) => { spawn("sh", ["-c", req.body.cmd]); execa("sh", ["-c", req.body.cmd]); });
