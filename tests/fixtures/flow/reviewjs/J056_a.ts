import { initTRPC } from "@trpc/server"; import { z } from "zod"; import { Pool } from "pg"; const pool = new Pool(); const t = initTRPC.create();
export const appRouter = t.router({ byName: t.procedure.input(z.object({ name: z.string() })).query(async ({ input }) => pool.query(`SELECT * FROM u WHERE name = '${input.name}'`)) });
