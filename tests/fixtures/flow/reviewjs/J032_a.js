const express = require("express"); const { Pool } = require("pg"); const pool = new Pool(); const app = express();
const sql = require("./sqltag");
app.get("/x", (req, res) => { pool.query(sql`SELECT * FROM t WHERE a = ${req.query.a}`); });
