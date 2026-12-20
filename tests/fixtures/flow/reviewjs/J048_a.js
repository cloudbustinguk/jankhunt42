const express = require("express"); const { Pool } = require("pg"); const pool = new Pool(); const app = express();
app.get("/x", (req, res, next) => { req.filter = "a = '" + req.query.a + "'"; next(); }, (req, res) => { pool.query("SELECT * FROM t WHERE " + req.filter); });
