const express = require("express"); const { Pool } = require("pg"); const pool = new Pool(); const app = express();
app.route("/items").get((req, res) => { pool.query("SELECT 1"); }).post((req, res) => { pool.query("INSERT INTO items VALUES ('" + req.body.n + "')"); });
