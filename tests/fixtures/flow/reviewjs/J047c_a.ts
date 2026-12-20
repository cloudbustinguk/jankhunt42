import express, { Request, Response, RequestHandler } from "express"; import { Pool } from "pg"; const pool = new Pool();
export const show: RequestHandler = async (req, res) => { await pool.query("SELECT * FROM t WHERE id = " + req.params.id); };
