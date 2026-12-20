const express = require("express"); const { Pool } = require("pg"); const pool = new Pool(); const app = express();
app.post("/x", (req, res) => { pool.query("SELECT * FROM t WHERE a = '" + pool.escapeIdentifier(req.body.a) + "'"); pool.query("SELECT * FROM t WHERE a = $$" + pool.escapeLiteral(req.body.a) + "$$"); });
