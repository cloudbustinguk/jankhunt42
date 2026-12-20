const express = require("express"); const { Pool } = require("pg"); const pool = new Pool(); const app = express();
const catchAsync = (fn) => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);
app.get("/x", catchAsync(async (req, res) => { await pool.query("SELECT " + req.query.a); }));
