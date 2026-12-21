const $ = require("jquery"); const { Pool } = require("pg"); const pool = new Pool();
$.post("/api/items", (data) => { pool.query("SELECT '" + data.body + "'"); });
