const express = require("express"); const knex = require("knex")({ client: "pg" }); const app = express();
app.post("/x", async (req, res) => { await knex.raw("DROP TABLE " + req.body.t); });
