import { useMutation, useQueryClient } from "@tanstack/react-query"
import { useNavigate, useSearch } from "@tanstack/react-router"
import { useTranslation } from "react-i18next"

import { NavLink } from "@/components/nav/link"
import { LogoMark } from "@/components/shell/logo"
import { type FieldSpec, SessionForm } from "@/features/session/form"
import { LoginControls } from "@/features/session/login-controls"
import { LoginWelcome } from "@/features/session/login-welcome"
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
    <main className="mx-auto flex w-full max-w-6xl flex-1 items-center px-4 py-6 sm:px-6 lg:py-12">
      <div className="grid w-full lg:min-h-160 lg:grid-cols-2 lg:overflow-hidden lg:rounded-2xl lg:border">
        <LoginWelcome />
        <div className="flex flex-col lg:min-h-160">
          <div className="flex items-center justify-between pb-10 lg:justify-end lg:px-6 lg:pt-6 lg:pb-0">
            <div className="flex items-center gap-2 lg:hidden">
              <LogoMark className="size-8" />
              <span className="text-lg">{t("app.name")}</span>
            </div>
            <LoginControls />
          </div>
          <div className="mx-auto flex w-full max-w-sm flex-1 flex-col justify-center gap-6 py-6 lg:px-2 lg:py-16">
            <div className="flex flex-col gap-2">
              <h1 className="text-2xl font-semibold tracking-tight">{t("login.title")}</h1>
              <p className="text-muted-foreground text-base">{t("login.description")}</p>
            </div>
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
            <div className="[&_button[type=submit]]:h-11 [&_button[type=submit]]:w-full [&_input]:h-11 [&_input]:text-base">
              <LoginForm />
            </div>
            {view === "unknown" ? (
              <NavLink to={SETUP_PATH} className="text-sm underline underline-offset-4">
                {t("login.setupLink")}
              </NavLink>
            ) : null}
          </div>
        </div>
      </div>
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
