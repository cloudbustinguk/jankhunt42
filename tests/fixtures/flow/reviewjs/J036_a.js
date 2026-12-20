const express = require("express"); const { Pool } = require("pg"); const pool = new Pool(); const app = express();
class Base { constructor(t) { this.table = t; } find() { return pool.query("SELECT * FROM " + this.table); } }
class Sub extends Base { table = "users"; }
app.get("/x", (req, res) => { new Sub(req.query.t).find(); });
