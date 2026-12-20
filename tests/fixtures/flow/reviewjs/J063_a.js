const express = require("express"); const { Sequelize } = require("sequelize"); const store = new Sequelize("x"); const app = express();
app.get("/x", async (req, res) => { await store.query("SELECT * FROM t WHERE a = " + req.query.a); });
