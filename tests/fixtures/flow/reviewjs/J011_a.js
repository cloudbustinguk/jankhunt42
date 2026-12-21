const express = require("express"); const { Pool } = require("pg"); const pool = new Pool(); const app = express();
app.get("/x", (req, res) => { let t = "users"; outer: for (const a of [1]) { for (const b of [1]) { t = req.query.t; break outer; } t = "x"; } pool.query("SELECT * FROM " + t); });
