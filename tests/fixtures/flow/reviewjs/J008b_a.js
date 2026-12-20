const express = require("express"); const { Pool } = require("pg"); const pool = new Pool(); const app = express();
class Repo { constructor(o) { this.table = "users"; for (const k in o) this[k] = o[k]; } find() { return pool.query("SELECT * FROM " + this.table); } }
app.get("/x", (req, res) => { new Repo(req.query).find(); });
