const express = require("express"); const { Pool } = require("pg"); const pool = new Pool(); const app = express();
class Repo { constructor() { this.table = "users"; } find() { return pool.query("SELECT * FROM " + this.table); } }
app.get("/x", (req, res) => { const r = new Repo(); r.table = req.body.table; r.find(); });
