import { Pool } from "pg"; const pool = new Pool();
const handler = async (request) => { const b = await request.json(); await pool.query("SELECT '" + b.x + "'"); };
export const GET = handler;
