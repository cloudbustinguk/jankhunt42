const express = require("express"); const { Pool } = require("pg"); const pool = new Pool(); const app = express();
const { clean } = require("./util");
app.get("/x", (req, res) => { pool.query("SELECT * FROM t WHERE id = " + clean(req.query.id)); });
