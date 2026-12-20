const express = require("express"); const { Pool } = require("pg"); const pool = new Pool(); const app = express();
const { z } = require("zod");
app.post("/x", (req, res) => { const v = z.object({ id: z.number().int() }).parse(req.body); pool.query("SELECT * FROM t WHERE id = " + v.id); });
