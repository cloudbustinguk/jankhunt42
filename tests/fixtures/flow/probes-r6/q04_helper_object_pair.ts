import express from "express"; import Database from "better-sqlite3";
const router = express.Router(); const db = new Database("x.db");
function whereOf(q: any) {
  const clauses: string[] = []; const params: unknown[] = [];
  if (q.action) { clauses.push("action = ?"); params.push(q.action); }
  if (q.kind) { clauses.push("kind IN (?)"); params.push(q.kind); }
  return { where: clauses.length ? "WHERE " + clauses.join(" AND ") : "", params };
}
router.get("/", (req, res) => {
  const { where, params } = whereOf(req.query);
  const rows = db.prepare(`SELECT * FROM audit ${where} ORDER BY ts DESC LIMIT ?`).all(...params, 50);   // want: bound
  res.json(rows);
});
