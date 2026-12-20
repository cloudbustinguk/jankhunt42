const express = require("express"); const { exec } = require("child_process"); const app = express();
app.use((req, res) => { const u = new URL(req.url, "http://x"); exec("ping -c 1 " + u.searchParams.get("host")); });
