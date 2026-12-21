const express = require("express"); const mysql = require("mysql2"); const conn = mysql.createConnection({}); const app = express();
app.get("/x", (req, res) => { conn.query(mysql.format("SELECT * FROM t WHERE a = ?", [String(req.query.a)])); });
