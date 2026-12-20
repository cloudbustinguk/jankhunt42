const express = require("express"); const sqlite3 = require("sqlite3").verbose(); const db = new sqlite3.Database(":memory:"); const app = express();
app.get("/x", (req, res) => { db.all("SELECT * FROM t WHERE a = '" + req.query.a + "'", (e, r) => res.json(r)); });
