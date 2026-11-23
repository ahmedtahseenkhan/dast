import { NextResponse } from "next/server";
import { auth } from "@/auth";
import { ownedBy } from "@/lib/data";
import { parseFilters } from "@/lib/filters";

export async function GET(request) {
  const session = await auth();
  if (!session?.user) return NextResponse.json({ error: "Not authenticated" }, { status: 401 });
  const parsed = parseFilters(Object.fromEntries(request.nextUrl.searchParams));
  if (!parsed.success) {
    return NextResponse.json({ error: "Invalid parameters" }, { status: 400 });
  }
  const { limit = 20, offset = 0, ...f } = parsed.data;
  const items = ownedBy(session.user.id, f).slice(offset, offset + limit)
    .map(({ publicId, customer, status, placed }) => ({ publicId, customer, status, placed }));
  return NextResponse.json({ items, limit, offset });
}
