// Intentionally vulnerable Express app used by drimt tests.
const express = require("express");
const cors = require("cors");
const { exec } = require("child_process");
const crypto = require("crypto");
const fs = require("fs");
const app = express();

app.use(cors({ origin: "*", credentials: true }));

app.get("/user", (req, res) => {
  db.query(`SELECT * FROM users WHERE id = ${req.query.id}`, (err, rows) => res.json(rows));
});

app.get("/run", (req, res) => {
  exec("ls " + req.query.dir, (e, out) => res.send(out));
});

app.get("/file", (req, res) => {
  res.sendFile(req.query.name);
});

app.get("/proxy", async (req, res) => {
  const r = await fetch(req.query.url);
  res.send(await r.text());
});

app.post("/users", async (req, res) => {
  const user = await User.create(req.body);
  res.json(user);
});

function render(el, html) {
  el.innerHTML = html;
}

const sessionToken = Math.random().toString(36);
const digest = crypto.createHash("md5").update("x").digest("hex");
process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0";
const https = require("https");
const agent = new https.Agent({ rejectUnauthorized: false });
jwt.verify(token, key, { algorithms: ["none"] });
console.log("login", password);

app.listen(3000);
