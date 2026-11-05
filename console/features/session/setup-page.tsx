import { useMutation, useQueryClient } from "@tanstack/react-query"
import { useNavigate } from "@tanstack/react-router"
import { useTranslation } from "react-i18next"

import { Loading } from "@/components/feedback/states"
import { NavLink } from "@/components/nav/link"
import { type FieldSpec, SessionForm } from "@/features/session/form"
import { useSetupView } from "@/features/session/use-setup-view"
import { leaveSession } from "@/lib/api/end-session"
import { runSecret } from "@/lib/api/secret-change"
import { setUpChange } from "@/lib/api/session"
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
// session, so the page opens the login page next. When an administrator
// exists, the page shows that in place of the form. When the next start of
// the server writes a new token, a note above the form says so. When the
// page cannot tell, it shows the form, and the server refuses a setup that
// is not needed.
export function SetupPage() {
  const { t } = useTranslation()
  const view = useSetupView()
  return (
    <main className="mx-auto flex w-full max-w-sm flex-1 flex-col justify-center gap-6 px-4 py-8">
      <h1 className="text-2xl font-semibold">{t("setup.title")}</h1>
      {view === "reading" ? <Loading rows={3} className="h-10" /> : null}
      {view === "done" ? (
        <p role="status" className="text-sm">
          {t("setup.exists")}
        </p>
      ) : null}
      {view === "new-token" ? (
        <p role="status" className="border-ochre/40 bg-ochre/10 rounded-lg border p-4 text-sm">
          {t("setup.newToken")}
        </p>
      ) : null}
      {view === "needed" || view === "new-token" || view === "unknown" ? <SetupForm /> : null}
      <NavLink to={LOGIN_PATH} className="text-sm underline underline-offset-4">
        {t("setup.loginLink")}
      </NavLink>
    </main>
  )
}

function SetupForm() {
  const { t } = useTranslation()
  const client = useQueryClient()
  const navigate = useNavigate()
  const { mutateAsync: setUp, reset } = useMutation(setUpChange())
  return (
    <SessionForm
      fields={FIELDS}
      submit="setup.submit"
      send={(value) =>
        runSecret(setUp, reset, { token: value("token"), user: value("user"), password: value("password") })
      }
      onDone={() => {
        saved(t("setup.done"))
        // The move comes first, so the setup page reads nothing more (07-server-state.md, "The end
        // of a session").
        void leaveSession(client, () => navigate({ to: LOGIN_PATH, replace: true }))
      }}
    />
  )
}
