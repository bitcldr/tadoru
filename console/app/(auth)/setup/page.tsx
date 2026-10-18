"use client"

import Link from "next/link"
import { useRouter } from "next/navigation"
import { useTranslation } from "react-i18next"

import { type FieldSpec, SessionForm } from "@/components/session/form"
import { setUp } from "@/lib/api/session"
import { saved } from "@/lib/feedback/toast"
import { LOGIN_PATH } from "@/lib/navigation"

const FIELDS: readonly FieldSpec<"token" | "user" | "password">[] = [
  { name: "token", label: "setup.token", help: "setup.tokenHelp", autoComplete: "off" },
  { name: "user", label: "setup.user", help: "setup.userHelp", autoComplete: "username" },
  {
    name: "password",
    label: "setup.password",
    help: "setup.passwordHelp",
    type: "password",
    autoComplete: "new-password",
  },
]

// Make the first administrator with the setup token. Setup starts no
// session, so the page opens the login page next. If an administrator
// exists, the server refuses, and the form shows its words.
export default function SetupPage() {
  const { t } = useTranslation()
  const router = useRouter()
  return (
    <main className="mx-auto flex w-full max-w-sm flex-1 flex-col justify-center gap-6 px-4 py-8">
      <h1 className="text-2xl font-semibold">{t("setup.title")}</h1>
      <SessionForm
        fields={FIELDS}
        submit="setup.submit"
        send={(value) => setUp({ token: value("token"), user: value("user"), password: value("password") })}
        onDone={() => {
          saved(t("setup.done"))
          router.replace(LOGIN_PATH)
        }}
      />
      <Link href={LOGIN_PATH} className="text-sm underline underline-offset-4">
        {t("setup.loginLink")}
      </Link>
    </main>
  )
}
