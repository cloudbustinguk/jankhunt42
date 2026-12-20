const express = require("express"); const { execFileSync } = require("child_process");
const app = express();
app.get("/n", (req, res) => {
  const q = `SELECT count(*) FROM t WHERE name = '${req.query.name}'`;
  res.send(execFileSync("psql", ["-At", "-c", q]).toString());     // want: request (psql -c runs its argument as SQL); same for sqlite3, mysql -e, duckdb -c
});
