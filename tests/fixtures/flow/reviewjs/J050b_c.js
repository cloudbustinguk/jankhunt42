import { Pool } from "pg"; const pool = new Pool();
export async function GET(request) { const b = await request.json(); await pool.query("SELECT '" + b.x + "'"); }
