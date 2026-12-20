import { Hono } from "hono"; import { sql } from "./sqltag";
const app = new Hono();
app.delete("/keys/:id", async (c) => {
  const { db } = c.get("core");
  const { rows } = await db.query(sql`select 1 from keys k where k.id = ${c.req.param("id")}`);   // want: unknown (the tag is another file's)
  return c.json(rows);
});
