import { redirect } from "next/navigation";

/** The sample dashboard route now sends people to the real home page. */
export default function DashboardPage() {
  redirect("/");
}
