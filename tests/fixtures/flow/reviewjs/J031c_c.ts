import express from "express"; import { sql } from "drizzle-orm"; import { drizzle } from "drizzle-orm/node-postgres"; const db = drizzle(process.env.DB!); const app = express();
app.get("/x", async (req, res) => { await db.execute(sql.raw(`SELECT * FROM t WHERE a = ${req.query.a}`)); });
