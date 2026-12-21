const express = require("express"); const { Pool } = require("pg"); const pool = new Pool(); const app = express();
app.get("/x", [auth, (req, res) => { pool.query("SELECT " + req.query.a); }]);
