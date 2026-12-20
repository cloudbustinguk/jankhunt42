const express = require("express"); const { MongoClient } = require("mongodb"); const app = express(); const users = new MongoClient("x").db("a").collection("users");
app.get("/u", async (req, res) => { res.json(await users.find({ $where: "this.name == '" + req.query.name + "'" }).toArray()); });
