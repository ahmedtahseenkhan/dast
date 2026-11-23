// In-memory records, two users who each own half of them.
import crypto from "node:crypto";

const salt = "precision-suite";
const hash = (pw) => crypto.pbkdf2Sync(pw, salt, 100000, 32, "sha256").toString("hex");

export const users = [
  { id: "1", email: "alice@example.com", name: "Alice", hash: hash("Precision-Pass-1") },
  { id: "2", email: "bob@example.com", name: "Bob", hash: hash("Precision-Pass-2") },
];

export function verify(email, password) {
  const user = users.find((u) => u.email === String(email || "").toLowerCase());
  if (!user) return null;
  const ok = crypto.timingSafeEqual(Buffer.from(user.hash, "hex"),
                                    Buffer.from(hash(String(password || "")), "hex"));
  return ok ? { id: user.id, email: user.email, name: user.name } : null;
}

const start = Date.UTC(2026, 0, 1);
export const orders = Array.from({ length: 60 }, (_, k) => {
  const i = k + 1;
  return {
    id: i,
    publicId: crypto.createHash("sha256").update(`order-${i}`).digest("hex").slice(0, 32)
      .replace(/(.{8})(.{4})(.{4})(.{4})(.{12})/, "$1-$2-$3-$4-$5"),
    owner: i % 2 ? "1" : "2",
    customer: `Customer ${i}`,
    status: ["open", "shipped", "closed"][i % 3],
    placed: new Date(start + i * 5 * 86400000).toISOString().slice(0, 10),
    note: "",
  };
});

export function ownedBy(userId, { q, status, from, to } = {}) {
  return orders.filter((o) => o.owner === userId
    && (!q || o.customer.toLowerCase().includes(q.toLowerCase()))
    && (!status || o.status === status)
    && (!from || o.placed >= from) && (!to || o.placed <= to));
}

export function findOwned(userId, id) {
  return orders.find((o) => o.owner === userId && String(o.id) === String(id)) || null;
}
