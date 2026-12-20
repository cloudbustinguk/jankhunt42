const express = require("express"); const mysql = require("mysql2"); const conn = mysql.createConnection({}); const app = express();
app.use(express.json());
app.post("/login", (req, res) => { conn.query("SELECT * FROM users WHERE name = '" + req.body.name + "'", (e, rows) => res.json(rows)); });
