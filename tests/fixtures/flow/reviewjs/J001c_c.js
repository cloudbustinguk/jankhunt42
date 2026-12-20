const express = require("express"); const { Pool } = require("pg"); const pool = new Pool(); const app = express();
app.get("/x", (req, res) => { const o = {}; o.t = o.t ?? req.query.t; pool.query("SELECT * FROM " + o.t); });
