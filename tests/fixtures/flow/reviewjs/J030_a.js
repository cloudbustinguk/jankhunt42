const express = require("express"); const { Pool } = require("pg"); const pool = new Pool(); const app = express();
const COLS = new Map([["n", "name"], ["a", "age"]]);
app.get("/x", (req, res) => { const col = COLS.get(req.query.sort) ?? "name"; pool.query("SELECT * FROM t ORDER BY " + col); });
