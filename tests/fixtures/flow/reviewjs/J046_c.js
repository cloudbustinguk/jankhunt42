const express = require("express"); const { Pool } = require("pg"); const pool = new Pool(); const app = express();
class Users { findByName(name) { return pool.query("SELECT * FROM users WHERE name = '" + name + "'"); } }
const users = new Users();
class Ctl { find(req, res) { return users.findByName(req.query.name); } }
const c = new Ctl();
app.get("/u", (req, res) => c.find(req, res));
