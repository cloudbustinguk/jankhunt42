const express = require("express"); const { Pool } = require("pg"); const pool = new Pool(); const app = express();
const SQL = require("sql-template-strings");
app.get("/x", (req, res) => { pool.query(SQL`SELECT * FROM t WHERE a = ${req.query.a}`); });
