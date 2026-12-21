const express = require("express"); const { Pool } = require("pg"); const pool = new Pool(); const app = express();
app.get("/x", (req, res) => { const x = req.query.x; { if (!/^[a-z]+$/.test(x)) { } else res.locals.ok = true; } pool.query("SELECT " + x); });
