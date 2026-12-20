const express = require("express"); const { Pool } = require("pg"); const pool = new Pool(); const app = express();
class Repo { constructor(o) { this.table = "users"; this.table = o.table; } find() { return pool.query("SELECT * FROM " + this.table); } }
app.get("/x", (req, res) => { new Repo(req.query).find(); });
