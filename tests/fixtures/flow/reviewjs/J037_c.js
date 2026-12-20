const $ = require("jquery"); const { Pool } = require("pg"); const pool = new Pool();
$.ajax("/api/items", (data) => { pool.query("SELECT '" + data.body + "'"); });
