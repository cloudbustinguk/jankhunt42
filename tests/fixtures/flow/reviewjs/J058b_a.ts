import express from "express"; import { DataSource } from "typeorm"; const ds = new DataSource({ type: "postgres" }); const app = express();
app.get("/x", async (req, res) => { await ds.transaction(async (em) => { await em.query("SELECT * FROM t WHERE a = " + req.query.a); }); });
