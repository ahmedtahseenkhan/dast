import { NextResponse } from "next/server";
import { auth } from "@/auth";
import { orders } from "@/lib/data";

export async function GET(request, { params }) {
  const session = await auth();
  if (!session?.user) return NextResponse.json({ error: "Not authenticated" }, { status: 401 });
  const { id } = await params;
  const o = orders.find((x) => x.publicId === id && x.owner === session.user.id);
  if (!o) return NextResponse.json({ error: "Not found" }, { status: 404 });
  return NextResponse.json({ publicId: o.publicId, customer: o.customer, status: o.status,
                             placed: o.placed, note: o.note });
}
