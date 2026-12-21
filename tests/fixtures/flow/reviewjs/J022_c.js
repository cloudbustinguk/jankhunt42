const express = require("express"); const { Pool } = require("pg"); const pool = new Pool(); const app = express();
const mysql = require("mysql2");
app.post("/x", (req, res) => { pool.query("SELECT * FROM t WHERE a = " + pool.escapeLiteral(req.body.a)); });
