const express = require("express"); const { Pool } = require("pg"); const pool = new Pool(); const app = express();
app.get("/x", (req, res) => { const m = new Map(); m.set("k", req.query.a); pool.query("SELECT " + m.get("k")); new Promise((resolve) => resolve(req.query.b)).then((v) => pool.query("SELECT " + v)); pool.query("SELECT x".replace("x", () => req.query.c)); });
