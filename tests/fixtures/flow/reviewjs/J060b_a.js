const express = require("express"); const { Pool } = require("pg"); const pool = new Pool(); const app = express();
app.get("/x", (req, res) => { pool.connect().then((c) => c.query("SELECT * FROM t WHERE a = " + req.query.a)); });
