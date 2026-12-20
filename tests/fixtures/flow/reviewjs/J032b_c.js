const express = require("express"); const { Pool } = require("pg"); const pool = new Pool(); const app = express();
app.get("/x", (req, res) => { pool.query("SELECT * FROM t WHERE id = " + req.query.id); });
