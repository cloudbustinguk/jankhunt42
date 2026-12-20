"use server";
import { Pool } from "pg"; const pool = new Pool();
export async function createItem(formData: FormData) { const name = formData.get("name"); await pool.query(`INSERT INTO t VALUES ('${name}')`); }
