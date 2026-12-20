const express = require("express"); const mysql = require("mysql2"); const conn = mysql.createConnection({}); const app = express();
const dbpool = mysql.createPool({});
app.get("/x", (req, res) => { dbpool.getConnection((err, c) => { c.query("SELECT * FROM t WHERE a = " + req.query.a, () => c.release()); }); });
