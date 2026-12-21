const express = require("express"); const knex = require("knex")({ client: "pg" }); const app = express();
app.post("/x", async (req, res) => { await knex.schema.raw("DROP TABLE " + req.body.t); });
