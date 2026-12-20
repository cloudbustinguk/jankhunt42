const express = require("express"); const { Pool } = require("pg"); const pool = new Pool(); const app = express();
app.get("/x", (req, res) => { const filter = "a = '" + req.query.a + "'"; pool.query("SELECT * FROM t WHERE " + filter); });
