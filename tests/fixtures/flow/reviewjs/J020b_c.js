const express = require("express"); const { Pool } = require("pg"); const pool = new Pool(); const app = express();
app.use(express.json());
app.post("/items", (req, res) => { const { len } = req.body; pool.query("SELECT * FROM items WHERE len = " + len + " AND n = " + req.body.ids.count); });
