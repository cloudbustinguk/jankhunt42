const express = require("express"); const { Pool } = require("pg"); const pool = new Pool(); const app = express();
class Ctl { constructor() { this.del = this.del.bind(this); } del(req, res) { pool.query("DELETE FROM t WHERE id = " + req.params.id); } }
const ctl = new Ctl();
app.delete("/x/:id", ctl.del);
