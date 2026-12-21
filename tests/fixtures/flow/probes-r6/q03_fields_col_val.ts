import express from "express"; import Database from "better-sqlite3";
const app = express(); const db = new Database("x.db");
app.post("/c/:id", (req, res) => {
  const body = req.body; const fields: { col: string; val: unknown }[] = [];
  if (body.enabled !== undefined) fields.push({ col: "shown_flag", val: body.enabled });
  if (body.role !== undefined) fields.push({ col: "label_text", val: body.role });
  if (fields.length > 0) {
    const setSql = fields.map((f) => `${f.col} = ?`).join(", ");
    const params = fields.map((f) => f.val);
    db.prepare(`UPDATE cols SET ${setSql} WHERE id = ?`).run(...params, req.params.id);   // want: bound
  }
  res.end();
});
