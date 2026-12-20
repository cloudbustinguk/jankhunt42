const express = require("express"); const { Pool } = require("pg"); const pool = new Pool(); const app = express();
app.post("/x", (req, res) => { const v = req.body; pool.query("SELECT * FROM t WHERE id = " + v.id); });
