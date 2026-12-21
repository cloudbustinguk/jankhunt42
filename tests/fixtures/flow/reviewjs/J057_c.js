const express = require("express"); const sql = require("mssql"); const app = express();
app.get("/x", async (req, res) => { await sql.query("SELECT * FROM t WHERE a = '" + req.query.a + "'"); });
