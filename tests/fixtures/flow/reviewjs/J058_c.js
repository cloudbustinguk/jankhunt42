const express = require("express"); const { Sequelize } = require("sequelize"); const sequelize = new Sequelize("x"); const app = express();
app.get("/x", async (req, res) => { await sequelize.query("SELECT * FROM users WHERE name = '" + req.query.name + "'"); });
