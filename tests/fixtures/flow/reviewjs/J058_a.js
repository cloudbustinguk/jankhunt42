const express = require("express"); const { Sequelize } = require("sequelize"); const sequelize = new Sequelize("x"); const app = express();
app.get("/x", async (req, res) => { await User.findAll({ where: sequelize.literal("name = '" + req.query.name + "'") }); });
