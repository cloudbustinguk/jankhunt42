const express = require("express"); const { Pool } = require("pg"); const pool = new Pool(); const app = express();
app.get("/x", (req, res) => { let t = req.query.t; t = t || "users"; pool.query("SELECT * FROM " + t); });
