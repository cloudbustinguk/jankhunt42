import express, { Request, Response, RequestHandler } from "express"; import { Pool } from "pg"; const pool = new Pool();
interface AuthRequest extends Request { user?: { id: string } }
export const show = async (req: AuthRequest, res: Response) => { await pool.query("SELECT * FROM t WHERE id = " + req.params.id); };
