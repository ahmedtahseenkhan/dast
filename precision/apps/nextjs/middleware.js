import NextAuth from "next-auth";
import { authConfig } from "@/auth.config";

export const { auth: middleware } = NextAuth(authConfig);

export const config = { matcher: ["/orders/:path*", "/search", "/api/orders/:path*"] };
