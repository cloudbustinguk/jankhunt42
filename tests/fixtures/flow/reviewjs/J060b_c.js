const express = require("express"); const { Pool } = require("pg"); const pool = new Pool(); const app = express();
app.get("/x", async (req, res) => { const c = await pool.connect(); c.query("SELECT * FROM t WHERE a = " + req.query.a); });
