const { Pool } = require("pg"); const pool = new Pool();
exports.show = async (req, res) => { const r = await pool.query("SELECT * FROM t WHERE id = " + req.params.id); res.json(r.rows); };
