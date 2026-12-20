const express = require("express"); const sql = require("mssql"); const app = express();
app.get("/x", async (req, res) => { const pool = await sql.connect({}); await pool.request().query("SELECT * FROM t WHERE a = '" + req.query.a + "'"); });
