import { AuthError } from "next-auth";
import { redirect } from "next/navigation";
import { signIn } from "@/auth";

export default async function Login({ searchParams }) {
  const { error } = await searchParams;
  async function login(formData) {
    "use server";
    try {
      await signIn("credentials", { email: formData.get("email"),
        password: formData.get("password"), redirectTo: "/orders" });
    } catch (e) {
      if (e instanceof AuthError) redirect("/login?error=1");
      throw e;
    }
  }
  return (
    <>
      <h1>Sign in</h1>
      {error && <p>Wrong email or password.</p>}
      <form action={login}>
        <input name="email" type="email" />
        <input name="password" type="password" />
        <button type="submit">Sign in</button>
      </form>
    </>
  );
}
