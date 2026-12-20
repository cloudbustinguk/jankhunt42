const express = require("express"); const pgp = require("pg-promise")(); const store = pgp("x"); const app = express();
app.get("/x", async (req, res) => { await store.any("SELECT * FROM t WHERE a = '" + req.query.a + "'"); await store.query("SELECT * FROM t WHERE a = $1:raw", [req.query.a]); });
