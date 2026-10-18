"use client"

import { CrashMessage } from "@/components/feedback/crash"

// A page failed, but the root layout still stands, so the theme and the strings work. Replaces the
// default page of Next.js, which has inline styles that the content security policy blocks
// (ADR-017).
export default function ErrorPage({ retry }: { error: unknown; retry: () => void }) {
  return <CrashMessage retry={retry} />
}
