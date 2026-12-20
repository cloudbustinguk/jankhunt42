const express = require("express"); const { Pool } = require("pg"); const pool = new Pool(); const app = express();
const router = express.Router();
router.param("uid", (req, res, next, uid) => { pool.query("SELECT * FROM u WHERE id = " + uid); next(); });
