const { Server } = require("socket.io"); const { Pool } = require("pg"); const pool = new Pool(); const io = new Server(3000);
io.on("connection", (socket) => { socket.on("chat", (msg) => { pool.query("INSERT INTO m VALUES ('" + msg + "')"); }); });
