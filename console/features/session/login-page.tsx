import { useMutation, useQueryClient } from "@tanstack/react-query"
import { useNavigate, useSearch } from "@tanstack/react-router"
import { useEffect, useEffectEvent, useState } from "react"
import { useTranslation } from "react-i18next"

import { NavLink } from "@/components/nav/link"
import { LogoMark } from "@/components/shell/logo"
import { type FieldSpec, SessionForm } from "@/features/session/form"
import { LoginControls } from "@/features/session/login-controls"
import { LoginWelcome } from "@/features/session/login-welcome"
import { Button, buttonVariants } from "@/components/ui/button"
import { focusesUser } from "@/features/session/setup-view"
import { useSetupView } from "@/features/session/use-setup-view"
import { forgetAnswers } from "@/lib/api/end-session"
import { codePhrase, codeRefusal, plainCode } from "@/lib/api/code"
import type { Problem } from "@/lib/api/problem"
import { runSecret } from "@/lib/api/secret-change"
import { type Login, logInChange } from "@/lib/api/session"
import { SETUP_PATH } from "@/lib/navigation"
import { nextPath } from "@/features/session/next-path"
import { cn } from "@/lib/utils"

// The name and the password that the server took, while the page asks for the code.
type Taken = { user: string; password: string }

// What the page asks for. A return from the code keeps the name, and has the problem that caused it.
type Step = { ask: "password"; user: string; problem: Problem | null } | ({ ask: "code" } & Taken)

const CODE_FIELDS: readonly FieldSpec<"code">[] = [
  { name: "code", label: "code.label", help: "code.help", type: "code", autoComplete: "one-time-code" },
]

// Log in. After login, the page opens next, or the overview. While no
// administrator can log in, a note above the form leads to setup. When an
// administrator exists, the page does not link to setup. When the page
// cannot tell, the link stays under the form. Once the page knows that the
// user logs in, the user name takes the focus, with a fine pointer only.
// On a wide screen, the welcome panel shows on the left. It comes after the
// form in the code, so a screen reader meets the login and its h1 first.
// If the account has a second factor, the page then asks for its code, in place of the name and the
// password.
export function LoginPage() {
  const { t } = useTranslation()
  const view = useSetupView()
  const [step, setStep] = useState<Step>({ ask: "password", user: "", problem: null })
  const askPassword = (user: string, problem: Problem | null = null) => setStep({ ask: "password", user, problem })
  return (
    <main className="mx-auto flex w-full max-w-6xl flex-1 items-center px-4 py-6 sm:px-6 lg:py-8">
      <div className="grid w-full lg:min-h-128 lg:grid-cols-2 lg:overflow-hidden lg:rounded-2xl lg:border">
        <div className="flex flex-col">
          <div className="flex items-center justify-between pb-10 lg:justify-end lg:px-6 lg:pt-6 lg:pb-0">
            <div className="flex items-center gap-2 lg:hidden">
              <LogoMark className="size-8" />
              <span className="text-lg">{t("app.name")}</span>
            </div>
            <LoginControls />
          </div>
          <div className="mx-auto flex w-full max-w-sm flex-1 flex-col justify-center gap-6 py-6 lg:px-2 lg:py-10">
            {step.ask === "code" ? (
              <>
                <h1 className="text-2xl font-semibold tracking-tight">{t("login.codeTitle")}</h1>
                <CodeForm taken={step} onBack={(problem) => askPassword(step.user, problem)} />
              </>
            ) : (
              <>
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
                <PasswordForm
                  user={step.user}
                  problem={step.problem}
                  focusUser={focusesUser(view, finePointer())}
                  onCode={(taken) => setStep({ ask: "code", ...taken })}
                />
                {view === "unknown" ? (
                  <NavLink to={SETUP_PATH} className="text-sm underline underline-offset-4">
                    {t("login.setupLink")}
                  </NavLink>
                ) : null}
              </>
            )}
          </div>
        </div>
        <LoginWelcome className="lg:order-first" />
      </div>
    </main>
  )
}

// Whether the main pointer is fine, such as a mouse. A phone has a coarse
// one.
function finePointer(): boolean {
  return typeof window.matchMedia === "function" && window.matchMedia("(pointer: fine)").matches
}

// The login as a change, and what follows it.
function useLogIn() {
  const client = useQueryClient()
  const navigate = useNavigate()
  const next = useSearch({ from: "/auth/login" }).next
  const { mutateAsync: logIn, reset } = useMutation(logInChange())
  return {
    send: (login: Login) => runSecret(logIn, reset, login),
    onDone: () => {
      // No answer of the last session reaches the next one.
      forgetAnswers(client)
      void navigate({ href: nextPath(next), replace: true, ignoreBlocker: true })
    },
  }
}

type PasswordFormProps = {
  // The name that the form opens with, or nothing.
  user: string
  problem: Problem | null
  focusUser: boolean
  // The password is right, and the account needs a code.
  onCode: (taken: Taken) => void
}

// The name and the password. After a return from the code, the password takes the focus, because the
// name is still there.
function PasswordForm({ user, problem, focusUser, onCode }: PasswordFormProps) {
  const { send, onDone } = useLogIn()
  return (
    <SessionForm
      fields={[
        { name: "user", label: "login.user", autoComplete: "username", value: user },
        { name: "password", label: "login.password", type: "password", autoComplete: "current-password" },
      ]}
      submit="login.submit"
      focus={user !== "" ? "password" : focusUser ? "user" : undefined}
      first={problem}
      takes={(refused, value) => {
        if (codeRefusal(refused) !== "needed") return false
        onCode({ user: value("user"), password: value("password") })
        return true
      }}
      send={(value) => send({ user: value("user"), password: value("password") })}
      onDone={onDone}
    />
  )
}

// The code, sent with the name and the password that the server took. The password lives in the state
// of the page alone. It goes with this form: after the login, at "Back", when the server refuses the
// password itself, and when the page closes. A browser can keep a page that the user left and show it
// again, so a page that hides drops the password too. A switch to another app, such as the one with the
// code, does not hide the page.
function CodeForm({ taken, onBack }: { taken: Taken; onBack: (problem: Problem | null) => void }) {
  const { t } = useTranslation()
  const { send, onDone } = useLogIn()
  const leave = useEffectEvent(() => onBack(null))
  useEffect(() => {
    const onHide = () => leave()
    window.addEventListener("pagehide", onHide)
    return () => window.removeEventListener("pagehide", onHide)
  }, [])
  return (
    <SessionForm
      fields={CODE_FIELDS}
      submit="login.submit"
      focus="code"
      takes={(problem) => {
        // A 401 that says nothing of the code refuses the password, such as one that somebody changed.
        if (problem.status !== 401 || codeRefusal(problem) !== null) return false
        onBack(problem)
        return true
      }}
      refusal={(problem) => {
        const refusal = codeRefusal(problem)
        if (refusal === null) return null
        const { key, values } = codePhrase(refusal, problem)
        // A text that is no code can have one wrong letter, so it stays.
        return { name: "code", error: { title: t(key, values) }, keeps: refusal === "invalid" }
      }}
      send={(value) => send({ user: taken.user, password: taken.password, code: plainCode(value("code")) })}
      onDone={onDone}
    >
      <Button type="button" variant="outline" className="h-11 w-full" onClick={() => onBack(null)}>
        {t("login.back")}
      </Button>
    </SessionForm>
  )
}
