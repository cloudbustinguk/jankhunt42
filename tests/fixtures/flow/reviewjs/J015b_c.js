const express = require("express"); const mysql = require("mysql2"); const conn = mysql.createConnection({}); const app = express();
app.post("/login", (req, res) => { conn.query("SELECT * FROM users WHERE pass = " + mysql.escape(req.body.pass).slice(1)); });
