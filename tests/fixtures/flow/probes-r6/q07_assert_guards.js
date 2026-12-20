const http = require("http"); const assert = require("assert"); const { Pool } = require("pg");
const pool = new Pool();
const TOUR = "0b9d6f1e-0000-4000-8000-000000000001";
http.createServer((req, res) => {
  const u = new URL(req.url, "http://x");
  const ids = u.searchParams.get("ids");
  assert.match(ids, /^[a-f0-9,-]+$/);                              // throws unless ids is hex, digits, comma, dash
  const t = u.searchParams.get("t");
  assert.equal(t, `eq.${TOUR}`);                                    // throws unless t is this constant
  pool.query(`SELECT * FROM seats WHERE id IN (${ids}) AND t = '${t}'`).then((r) => res.end(JSON.stringify(r.rows)));   // want: sanitised (medium) for ids, fixed for t; never request
});
