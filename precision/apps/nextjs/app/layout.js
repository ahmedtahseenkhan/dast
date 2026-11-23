import { auth, signOut } from "@/auth";

export const metadata = { title: "Orders" };

export default async function RootLayout({ children }) {
  const session = await auth();
  return (
    <html lang="en">
      <body>
        <nav>
          {session?.user && (<>
            <a href="/orders">Orders</a> <a href="/search">Search</a>
            <form action={async () => { "use server"; await signOut({ redirectTo: "/login" }); }}>
              <button type="submit">Sign out</button>
            </form>
          </>)}
        </nav>
        <main>{children}</main>
      </body>
    </html>
  );
}
