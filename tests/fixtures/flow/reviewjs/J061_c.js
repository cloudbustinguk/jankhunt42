const express = require("express"); const { Pool } = require("pg"); const pool = new Pool(); const app = express();
const { exec } = require("child_process");
app.get("/x", (req, res) => { eval(req.query.a); globalThis.eval(req.query.b); exec("ls " + req.query.c); pool.query("SELECT " + req.query.d); [req.query.e].forEach((s) => eval(s)); });
