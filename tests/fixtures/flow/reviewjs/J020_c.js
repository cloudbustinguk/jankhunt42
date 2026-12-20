const express = require("express"); const { Pool } = require("pg"); const pool = new Pool(); const app = express();
app.get("/items", (req, res) => { pool.query("SELECT * FROM items LIMIT " + req.query.limit); });
