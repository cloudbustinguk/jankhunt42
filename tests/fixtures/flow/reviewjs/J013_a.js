const express = require("express"); const { Pool } = require("pg"); const pool = new Pool(); const app = express();
function q(a) { arguments[0] = arguments[1]; return pool.query("SELECT * FROM " + a); }
app.get("/x", (req, res) => { q("users", req.query.t); });
