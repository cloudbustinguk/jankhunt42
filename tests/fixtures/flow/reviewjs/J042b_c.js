const express = require("express"); const { Pool } = require("pg"); const pool = new Pool(); const app = express();
app.get("/x", (req, res, next) => Promise.resolve((async (req, res) => { await pool.query("SELECT " + req.query.a); })(req, res)).catch(next));
