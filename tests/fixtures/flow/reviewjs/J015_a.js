const express = require("express"); const mysql = require("mysql2"); const conn = mysql.createConnection({}); const app = express();
app.use(express.json());
app.post("/login", (req, res) => { conn.query("SELECT * FROM users WHERE name = ? AND pass = ?", [req.body.name, req.body.pass], (e, rows) => res.json(rows)); });
