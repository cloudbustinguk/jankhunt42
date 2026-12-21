const express = require("express"); const { Pool } = require("pg"); const pool = new Pool(); const app = express();
class Repo { constructor(o) { this.table = "users"; Object.assign(this, o); } find() { return pool.query("SELECT * FROM " + this.table); } }
app.get("/x", (req, res) => { new Repo(req.query).find(); });
