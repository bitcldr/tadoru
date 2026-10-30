"use client"

import { Suspense } from "react"
import { useTranslation } from "react-i18next"

import { Loading } from "@/components/feedback/states"
import { NavLink } from "@/components/nav/link"
import { type FieldSpec, SessionForm } from "@/components/session/form"
import { buttonVariants } from "@/components/ui/button"
import { useNav, useNavSearch } from "@/hooks/use-nav"
import { useSetupView } from "@/hooks/use-setup-view"
import { logIn } from "@/lib/api/session"
import { SETUP_PATH } from "@/lib/navigation"
import { nextPath } from "@/lib/session/next-path"
import { cn } from "@/lib/utils"

const FIELDS: readonly FieldSpec<"user" | "password">[] = [
  { name: "user", label: "login.user", autoComplete: "username" },
  { name: "password", label: "login.password", type: "password", autoComplete: "current-password" },
]

// Log in. After login, the page opens next, or the overview. While no
// administrator can log in, a note above the form leads to setup. When an
// administrator exists, the page does not link to setup. When the page
// cannot tell, the link stays under the form.
export default function LoginPage() {
  const { t } = useTranslation()
  const view = useSetupView()
  return (
    <main className="mx-auto flex w-full max-w-sm flex-1 flex-col justify-center gap-6 px-4 py-8">
      <h1 className="text-2xl font-semibold">{t("login.title")}</h1>
      {view === "needed" || view === "new-token" ? (
        <div className="flex flex-col items-start gap-3 rounded-lg border p-4">
          <p role="status" className="text-sm">
            {t("login.noAdmin")}
          </p>
          <NavLink href={SETUP_PATH} className={cn(buttonVariants({ variant: "outline" }))}>
            {t("login.setUpNow")}
          </NavLink>
        </div>
      ) : null}
      {/* The static export needs a Suspense boundary around useSearchParams. */}
      <Suspense fallback={<Loading rows={3} className="h-10" />}>
        <LoginForm />
      </Suspense>
      {view === "unknown" ? (
        <NavLink href={SETUP_PATH} className="text-sm underline underline-offset-4">
          {t("login.setupLink")}
        </NavLink>
      ) : null}
    </main>
  )
}

function LoginForm() {
  const nav = useNav()
  const searchParams = useNavSearch()
  return (
    <SessionForm
      fields={FIELDS}
      submit="login.submit"
      send={(value) => logIn({ user: value("user"), password: value("password") })}
      onDone={() => nav.replace(nextPath(searchParams.get("next")))}
    />
  )
}
