import { notFound, redirect } from "next/navigation";
import { auth } from "@/auth";
import { findOwned } from "@/lib/data";

export default async function Edit({ params }) {
  const session = await auth();
  const o = findOwned(session.user.id, (await params).id);
  if (!o) notFound();
  async function save(formData) {
    "use server";
    const me = await auth();
    const mine = me?.user && findOwned(me.user.id, o.id);
    if (!mine) notFound();
    mine.note = String(formData.get("note") || "").slice(0, 500);
    redirect(`/orders/${o.id}`);
  }
  return (<><h1>Edit {o.customer}</h1>
    <form action={save}><textarea name="note" defaultValue={o.note} />
      <button type="submit">Save</button></form></>);
}
