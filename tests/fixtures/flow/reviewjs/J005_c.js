const express = require("express"); const { Pool } = require("pg"); const pool = new Pool(); const app = express();
app.get("/x", (req, res) => { const a = ["users"]; a.push(req.query.t); pool.query("SELECT * FROM " + a[1]); });
