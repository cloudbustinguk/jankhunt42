const express = require("express"); const { Pool } = require("pg"); const pool = new Pool(); const app = express();
const crypto = require("crypto");
app.get("/x", (req, res) => { const h = crypto.createHash("sha256").update(req.query.a).digest("hex"); const d = new Date(req.query.d).toISOString(); pool.query("SELECT * FROM t WHERE h = '" + h + "'"); pool.query("SELECT * FROM t WHERE d = '" + d + "'"); });
