const express = require("express"); const { Pool } = require("pg"); const pool = new Pool(); const app = express();
const asyncHandler = require("express-async-handler");
app.get("/x", asyncHandler(async (req, res) => { await pool.query("SELECT " + req.query.a); }));
