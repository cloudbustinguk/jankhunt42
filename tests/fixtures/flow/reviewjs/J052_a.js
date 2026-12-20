const http = require("http"); const { exec } = require("child_process");
http.createServer((req, res) => { const u = new URL(req.url, "http://x"); exec("ping -c 1 " + u.searchParams.get("host")); }).listen(3000);
