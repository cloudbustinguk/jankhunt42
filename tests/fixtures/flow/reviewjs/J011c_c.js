const express = require("express"); const { Pool } = require("pg"); const pool = new Pool(); const app = express();
app.get("/x", (req, res) => { let t = "users"; { t = req.query.t; if (!res.z) t = "x"; } pool.query("SELECT * FROM " + t); });
