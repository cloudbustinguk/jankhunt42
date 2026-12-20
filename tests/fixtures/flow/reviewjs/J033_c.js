const fastify = require("fastify")(); const { Pool } = require("pg"); const pool = new Pool();
fastify.get("/x", async (req) => pool.query("SELECT * FROM u LIMIT " + req.query.n));
