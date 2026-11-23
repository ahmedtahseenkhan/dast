import { notFound } from "next/navigation";
import { auth } from "@/auth";
import { findOwned } from "@/lib/data";

export default async function Order({ params }) {
  const session = await auth();
  const o = findOwned(session.user.id, (await params).id);
  if (!o) notFound();
  return (<><h1>{o.customer}</h1><p>{o.status} · {o.placed}</p><p>{o.note}</p>
    <a href={`/orders/${o.id}/edit`}>Edit</a></>);
}
