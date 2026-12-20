import { PrismaClient, Prisma } from "@prisma/client"; import express from "express"; const prisma = new PrismaClient(); const app = express();
app.get("/x", async (req, res) => { await prisma.$queryRawUnsafe("SELECT * FROM t WHERE id IN (1" + req.query.sep + "2)"); });
