const express = require("express"); const pgp = require("pg-promise")(); const db = pgp("x"); const app = express();
app.get("/x", async (req, res) => { await db.query("SELECT * FROM t WHERE a = '" + req.query.a + "'"); });
