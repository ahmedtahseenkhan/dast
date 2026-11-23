// A correctly built Express app, per Express's own security best practices: helmet,
// a server-side session, a per-session anti-CSRF token on every form, validated input,
// auto-escaped EJS templates, and records only their owner can see.
const crypto = require("node:crypto");
const express = require("express");
const session = require("express-session");
const helmet = require("helmet");

const salt = "precision-suite";
const hash = (pw) => crypto.pbkdf2Sync(pw, salt, 100000, 32, "sha256").toString("hex");
const users = {
  "alice@example.com": { id: "1", hash: hash("Precision-Pass-1") },
  "bob@example.com": { id: "2", hash: hash("Precision-Pass-2") },
};
const start = Date.UTC(2026, 0, 1);
const orders = Array.from({ length: 60 }, (_, k) => ({
  id: k + 1, owner: (k + 1) % 2 ? "1" : "2", customer: `Customer ${k + 1}`,
  status: ["open", "shipped", "closed"][(k + 1) % 3],
  placed: new Date(start + (k + 1) * 5 * 86400000).toISOString().slice(0, 10), note: "",
}));

const app = express();
app.set("view engine", "ejs");
app.use(helmet());
app.use(express.urlencoded({ extended: false, limit: "10kb" }));
app.use(session({
  secret: process.env.SESSION_SECRET, resave: false, saveUninitialized: false,
  cookie: { httpOnly: true, sameSite: "lax", maxAge: 8 * 3600 * 1000 },
}));

function csrf(req) {
  if (!req.session.csrf) req.session.csrf = crypto.randomBytes(32).toString("hex");
  return req.session.csrf;
}
function checkCsrf(req, res, next) {
  const sent = Buffer.from(String(req.body._csrf || ""));
  const want = Buffer.from(String(req.session.csrf || ""));
  if (sent.length !== want.length || !want.length || !crypto.timingSafeEqual(sent, want)) {
    return res.status(403).send("Invalid CSRF token");
  }
  next();
}
const page = (req, res, view, locals = {}) =>
  res.render(view, { user: req.session.user, csrf: csrf(req), ...locals });
const signedIn = (req, res, next) => (req.session.user ? next() : res.redirect("/login"));
const apiSignedIn = (req, res, next) =>
  (req.session.user ? next() : res.status(401).json({ error: "Not authenticated" }));

const ISO = /^\d{4}-\d{2}-\d{2}$/;
function filters(query) {
  const one = (v) => (Array.isArray(v) ? v[0] : v);
  const f = { q: one(query.q) || "", status: one(query.status) || "",
              from: one(query.from) || "", to: one(query.to) || "" };
  const ok = f.q.length <= 100 && ["", "open", "shipped", "closed"].includes(f.status)
    && [f.from, f.to].every((d) => d === "" || (ISO.test(d) && !isNaN(Date.parse(d))));
  return ok ? f : null;
}
const owned = (uid, f) => orders.filter((o) => o.owner === uid
  && (!f.q || o.customer.toLowerCase().includes(f.q.toLowerCase()))
  && (!f.status || o.status === f.status) && (!f.from || o.placed >= f.from)
  && (!f.to || o.placed <= f.to));
const find = (uid, id) => orders.find((o) => o.owner === uid && String(o.id) === String(id));

app.get("/", (req, res) => res.redirect(req.session.user ? "/orders" : "/login"));
app.get("/login", (req, res) => page(req, res, "login", { error: null }));
app.post("/login", checkCsrf, (req, res) => {
  const u = users[String(req.body.email || "").toLowerCase()];
  const ok = u && crypto.timingSafeEqual(Buffer.from(u.hash, "hex"),
                                         Buffer.from(hash(String(req.body.password || "")), "hex"));
  if (!ok) return page(req, res, "login", { error: "Wrong email or password." });
  req.session.regenerate(() => { req.session.user = u.id; res.redirect("/orders"); });
});
app.post("/logout", checkCsrf, (req, res) => req.session.destroy(() => res.redirect("/login")));

app.get("/orders", signedIn, (req, res) => {
  const f = filters(req.query);
  const pageNo = Math.min(Math.max(parseInt(req.query.page, 10) || 1, 1), 1000);
  const rows = f ? owned(req.session.user, f).slice((pageNo - 1) * 20, pageNo * 20) : [];
  page(req, res, "orders", { rows, f: f || {}, invalid: !f, pageNo });
});
app.get("/orders/:id(\\d+)", signedIn, (req, res) => {
  const o = find(req.session.user, req.params.id);
  return o ? page(req, res, "order", { o }) : res.status(404).send("Not found");
});
app.get("/orders/:id(\\d+)/edit", signedIn, (req, res) => {
  const o = find(req.session.user, req.params.id);
  return o ? page(req, res, "edit", { o }) : res.status(404).send("Not found");
});
app.post("/orders/:id(\\d+)", signedIn, checkCsrf, (req, res) => {
  const o = find(req.session.user, req.params.id);
  if (!o) return res.status(404).send("Not found");
  o.note = String(req.body.note || "").slice(0, 500);
  res.redirect(`/orders/${o.id}`);
});
app.get("/search", signedIn, (req, res) => {
  const q = String((Array.isArray(req.query.q) ? req.query.q[0] : req.query.q) || "").slice(0, 100);
  page(req, res, "search", { q, results: q ? owned(req.session.user, { q }).slice(0, 20) : [] });
});
app.get("/api/orders", apiSignedIn, (req, res) => {
  const f = filters(req.query);
  const limit = Number(req.query.limit ?? 20), offset = Number(req.query.offset ?? 0);
  if (!f || !Number.isInteger(limit) || limit < 1 || limit > 100
      || !Number.isInteger(offset) || offset < 0 || offset > 10000) {
    return res.status(400).json({ error: "Invalid parameters" });
  }
  res.json({ items: owned(req.session.user, f).slice(offset, offset + limit)
    .map(({ id, customer, status, placed }) => ({ id, customer, status, placed })), limit, offset });
});
app.use((req, res) => res.status(404).send("Not found"));
// Honour the status an error carries (413 for an oversized body, 400 for bad input).
app.use((err, req, res, next) => res.status(err.status || 500)
  .send(err.expose ? err.message : "Something went wrong"));

app.listen(3000, () => console.log("listening on 3000"));
