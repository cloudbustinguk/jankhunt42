const express = require("express"); const { Pool } = require("pg"); const pool = new Pool(); const app = express();
app.get("/x", (req, res) => { const parts = ["id", "name"]; parts.splice(1, 0, req.query.col); pool.query("SELECT " + parts.join(", ") + " FROM t"); });
