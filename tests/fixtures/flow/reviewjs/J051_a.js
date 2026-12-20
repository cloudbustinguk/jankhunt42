const fastify = require("fastify")(); const { Pool } = require("pg"); const pool = new Pool();
fastify.route({ method: "GET", url: "/r", handler: async (request, reply) => pool.query("SELECT * FROM u WHERE s = '" + request.query.s + "'") });
