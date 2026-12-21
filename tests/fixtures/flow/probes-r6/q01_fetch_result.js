const express = require("express"); const app = express();
app.post("/s", async (req, res) => {
  const response = await fetch("https://api.example.test/v1", { method: "POST", body: JSON.stringify({ prompt: req.body.text }) });
  const data = await response.json();
  res.json({ out: eval(data.output) });   // want: unknown (text comes back from another service)
});
