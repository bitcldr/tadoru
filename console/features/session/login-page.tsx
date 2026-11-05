import { useMutation, useQueryClient } from "@tanstack/react-query"
import { useNavigate, useSearch } from "@tanstack/react-router"
import { useTranslation } from "react-i18next"

import { NavLink } from "@/components/nav/link"
import { type FieldSpec, SessionForm } from "@/features/session/form"
import { buttonVariants } from "@/components/ui/button"
import { useSetupView } from "@/features/session/use-setup-view"
import { forgetAnswers } from "@/lib/api/end-session"
import { runSecret } from "@/lib/api/secret-change"
import { logInChange } from "@/lib/api/session"
import { SETUP_PATH } from "@/lib/navigation"
import { nextPath } from "@/features/session/next-path"
import { cn } from "@/lib/utils"

const FIELDS: readonly FieldSpec<"user" | "password">[] = [
  { name: "user", label: "login.user", autoComplete: "username" },
  { name: "password", label: "login.password", type: "password", autoComplete: "current-password" },
]

// Log in. After login, the page opens next, or the overview. While no
// administrator can log in, a note above the form leads to setup. When an
// administrator exists, the page does not link to setup. When the page
// cannot tell, the link stays under the form.
export function LoginPage() {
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
          <NavLink to={SETUP_PATH} className={cn(buttonVariants({ variant: "outline" }))}>
            {t("login.setUpNow")}
          </NavLink>
        </div>
      ) : null}
      <LoginForm />
      {view === "unknown" ? (
        <NavLink to={SETUP_PATH} className="text-sm underline underline-offset-4">
          {t("login.setupLink")}
        </NavLink>
      ) : null}
    </main>
  )
}

function LoginForm() {
  const client = useQueryClient()
  const navigate = useNavigate()
  const next = useSearch({ from: "/auth/login" }).next
  const { mutateAsync: logIn, reset } = useMutation(logInChange())
  return (
    <SessionForm
      fields={FIELDS}
      submit="login.submit"
      send={(value) => runSecret(logIn, reset, { user: value("user"), password: value("password") })}
      onDone={() => {
        // No answer of the last session reaches the next one.
        forgetAnswers(client)
        void navigate({ href: nextPath(next), replace: true, ignoreBlocker: true })
      }}
    />
  )
}
