const crypto = require("crypto");
const https = require("https");

const config = { token: "ghp_fake_not_a_real_token_1234" };

function q(db, id) {
  return db.query(`SELECT * FROM orders WHERE id = ${id}`);
}

function agent() {
  return new https.Agent({ rejectUnauthorized: false });
}

function digest(s) {
  return crypto.createHash("sha1").update(s).digest("hex");
}

const m = /a(b)/.exec("ab");
