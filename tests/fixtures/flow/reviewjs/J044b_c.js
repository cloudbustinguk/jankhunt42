const express = require("express"); const { Pool } = require("pg"); const pool = new Pool(); const app = express();
const router = express.Router();
router.use("/:uid", (req, res, next) => { pool.query("SELECT * FROM u WHERE id = " + req.params.uid); next(); });
