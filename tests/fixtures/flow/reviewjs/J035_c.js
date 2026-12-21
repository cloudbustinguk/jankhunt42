const express = require("express"); const { Pool } = require("pg"); const pool = new Pool(); const app = express();
app.get("/x", (req, res) => { const d = new Date(req.query.d); pool.query("SELECT * FROM t WHERE d = '" + d + "'"); });
