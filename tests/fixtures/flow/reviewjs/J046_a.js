const express = require("express"); const { Pool } = require("pg"); const pool = new Pool(); const app = express();
class Users { findByName(name) { return pool.query("SELECT * FROM users WHERE name = '" + name + "'"); } }
class Ctl { constructor(users) { this.users = users; } find(req, res) { return this.users.findByName(req.query.name); } }
const c = new Ctl(new Users());
app.get("/u", (req, res) => c.find(req, res));
