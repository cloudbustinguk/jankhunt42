import express from "express"; import { DataSource } from "typeorm"; const ds = new DataSource({ type: "postgres" }); const app = express();
app.get("/x", async (req, res) => { await ds.manager.query("SELECT * FROM t WHERE a = " + req.query.a); });
