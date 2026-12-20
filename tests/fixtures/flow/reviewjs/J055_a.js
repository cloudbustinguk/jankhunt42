const { Pool } = require("pg"); const pool = new Pool();
exports.handler = async (event) => { await pool.query("SELECT * FROM t WHERE id = " + event.queryStringParameters.id); return { statusCode: 200 }; };
