const fastify = require("fastify")(); const { Pool } = require("pg"); const pool = new Pool();
fastify.get("/x", { schema: { querystring: { type: "object", properties: { n: { type: "integer" } }, required: ["n"] } } }, async (req) => pool.query("SELECT * FROM u LIMIT " + req.query.n));
