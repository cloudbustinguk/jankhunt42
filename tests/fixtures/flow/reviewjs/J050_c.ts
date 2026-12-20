import { Pool } from "pg"; const pool = new Pool();
export async function POST(request: Request) { const formData = await request.formData(); const name = formData.get("name"); await pool.query(`INSERT INTO t VALUES ('${name}')`); }
