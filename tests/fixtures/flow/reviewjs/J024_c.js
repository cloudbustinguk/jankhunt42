const express = require("express"); const { Pool } = require("pg"); const pool = new Pool(); const app = express();
const COLS = ["name", "age"];
app.get("/x", (req, res) => { const q = req.query; if (!COLS.includes(req.query.sort)) return; req.query.sort = req.query.other; pool.query("SELECT * FROM t ORDER BY " + req.query.sort); });
