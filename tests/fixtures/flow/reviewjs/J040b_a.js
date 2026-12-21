const express = require("express"); const { Pool } = require("pg"); const pool = new Pool(); const app = express();
module.exports = class UserController { static show(req, res) { return pool.query("SELECT * FROM users WHERE id = " + req.params.id); } };
app.get("/u/:id", module.exports.show);
