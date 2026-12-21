const express = require("express"); const { Pool } = require("pg"); const pool = new Pool(); const app = express();
app.get("/x", (req, res) => { let n = req.query.n; n -= 0; pool.query("SELECT * FROM t LIMIT " + n); });
