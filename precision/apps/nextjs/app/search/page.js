import { auth } from "@/auth";
import { ownedBy } from "@/lib/data";

export default async function Search({ searchParams }) {
  const session = await auth();
  const q = String((await searchParams).q || "").slice(0, 100);
  const results = q ? ownedBy(session.user.id, { q }).slice(0, 20) : [];
  return (<><h1>Search</h1>
    <form method="get" action="/search"><input name="q" defaultValue={q} />
      <button type="submit">Go</button></form>
    <p>{results.length} result(s) for &quot;{q}&quot;</p>
    <ul>{results.map((o) => <li key={o.id}>{o.customer}</li>)}</ul></>);
}
