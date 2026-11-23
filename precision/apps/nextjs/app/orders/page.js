import { auth } from "@/auth";
import { ownedBy } from "@/lib/data";
import { parseFilters } from "@/lib/filters";

export default async function Orders({ searchParams }) {
  const session = await auth();
  const parsed = parseFilters(await searchParams);
  const f = parsed.success ? parsed.data : {};
  const page = f.page || 1;
  const rows = parsed.success ? ownedBy(session.user.id, f).slice((page - 1) * 20, page * 20) : [];
  return (
    <>
      <h1>Orders</h1>
      <form method="get" action="/orders">
        <input name="q" defaultValue={f.q || ""} />
        <select name="status" defaultValue={f.status || ""}>
          <option value="">any</option><option>open</option><option>shipped</option><option>closed</option>
        </select>
        <input type="date" name="from" /><input type="date" name="to" />
        <button type="submit">Filter</button>
      </form>
      {!parsed.success && <p>Those filters are not valid.</p>}
      <table><tbody>{rows.map((o) => (
        <tr key={o.id}><td><a href={`/orders/${o.id}`}>{o.customer}</a></td>
          <td>{o.status}</td><td>{o.placed}</td></tr>))}</tbody></table>
      <a href={`/orders?page=${page + 1}`}>Next</a>
    </>
  );
}
