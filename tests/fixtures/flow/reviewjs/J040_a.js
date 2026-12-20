const express = require("express"); const { Pool } = require("pg"); const pool = new Pool(); const app = express();
const Repo = class { find(name) { return pool.query("SELECT * FROM users WHERE name = '" + name + "'"); } };
app.get("/x", (req, res) => { new Repo().find(req.query.name); });
