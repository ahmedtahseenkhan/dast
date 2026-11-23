// The part of the Auth.js config the Edge middleware can load (no providers, no
// node:crypto) — Auth.js v5's documented split for middleware.
export const authConfig = {
  pages: { signIn: "/login" },
  session: { strategy: "jwt", maxAge: 8 * 3600 },
  trustHost: true,
  providers: [],
  callbacks: {
    // Pages go to the sign-in page; an API route answers 401 itself.
    authorized: ({ auth: session, request }) =>
      request.nextUrl.pathname.startsWith("/api/") || !!session?.user,
    jwt: ({ token, user }) => (user ? { ...token, uid: user.id } : token),
    session: ({ session, token }) => ({ ...session, user: { ...session.user, id: token.uid } }),
  },
};
