const express = require("express"); const { Pool } = require("pg"); const pool = new Pool(); const app = express();
app.get("/x", (req, res) => { let t = "users"; eval("t = req.query.t"); pool.query("SELECT * FROM " + t); });
