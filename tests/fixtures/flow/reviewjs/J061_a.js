const express = require("express"); const { Pool } = require("pg"); const pool = new Pool(); const app = express();
const { exec } = require("child_process");
app.get("/x", (req, res) => { eval.call(null, req.query.a); globalThis["eval"](req.query.b); exec.call(null, "ls " + req.query.c); pool.query.call(pool, "SELECT " + req.query.d); [req.query.e].forEach(eval); });
