const express = require("express"); const { Pool } = require("pg"); const pool = new Pool(); const app = express();
app.get("/x", (req, res) => { let t = "users"; blk: { t = req.query.t; if (res.z) break blk; t = "x"; } pool.query("SELECT * FROM " + t); });
