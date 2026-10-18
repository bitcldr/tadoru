"use client"

import Link from "next/link"
import { useRouter, useSearchParams } from "next/navigation"
import { Suspense } from "react"
import { useTranslation } from "react-i18next"

import { Loading } from "@/components/feedback/states"
import { type FieldSpec, SessionForm } from "@/components/session/form"
import { logIn } from "@/lib/api/session"
import { SETUP_PATH } from "@/lib/navigation"
import { nextPath } from "@/lib/session/next-path"

const FIELDS: readonly FieldSpec<"user" | "password">[] = [
  { name: "user", label: "login.user", autoComplete: "username" },
  { name: "password", label: "login.password", type: "password", autoComplete: "current-password" },
]

// Log in. After login, the page opens next, or the overview. The server
// cannot say yet whether setup is still needed (E5), so the page always
// links to setup.
export default function LoginPage() {
  const { t } = useTranslation()
  return (
    <main className="mx-auto flex w-full max-w-sm flex-1 flex-col justify-center gap-6 px-4 py-8">
      <h1 className="text-2xl font-semibold">{t("login.title")}</h1>
      {/* The static export needs a Suspense boundary around useSearchParams. */}
      <Suspense fallback={<Loading rows={3} className="h-10" />}>
        <LoginForm />
      </Suspense>
      <Link href={SETUP_PATH} className="text-sm underline underline-offset-4">
        {t("login.setupLink")}
      </Link>
    </main>
  )
}

function LoginForm() {
  const router = useRouter()
  const searchParams = useSearchParams()
  return (
    <SessionForm
      fields={FIELDS}
      submit="login.submit"
      send={(value) => logIn({ user: value("user"), password: value("password") })}
      onDone={() => router.replace(nextPath(searchParams.get("next")))}
    />
  )
}
