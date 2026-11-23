import { z } from "zod";

const isoDate = z.string().regex(/^\d{4}-\d{2}-\d{2}$/).refine((v) => !isNaN(Date.parse(v)));

export const Filters = z.object({
  q: z.string().max(100).optional(),
  status: z.enum(["open", "shipped", "closed"]).optional(),
  from: isoDate.optional(),
  to: isoDate.optional(),
  page: z.coerce.number().int().min(1).max(1000).optional(),
  limit: z.coerce.number().int().min(1).max(100).optional(),
  offset: z.coerce.number().int().min(0).max(10000).optional(),
});

/** Empty strings (an unfilled form field) count as absent, as in a real filter form. */
export function parseFilters(params) {
  const entries = Object.entries(params).filter(([, v]) => v !== "" && v !== undefined)
    .map(([k, v]) => [k, Array.isArray(v) ? v[0] : v]);
  return Filters.safeParse(Object.fromEntries(entries));
}
