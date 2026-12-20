import { PrismaClient, Prisma } from "@prisma/client"; import express from "express"; const prisma = new PrismaClient(); const app = express();
app.get("/x", async (req, res) => { await prisma.$queryRaw`SELECT * FROM t WHERE id IN (${Prisma.join([1, 2], req.query.sep as string)})`; });
