const express = require("express"); const mysql = require("mysql2"); const conn = mysql.createConnection({}); const app = express();
app.post("/x", (req, res) => { conn.query("SELECT * FROM t WHERE a LIKE '%" + String(req.body.a) + "%'"); });
