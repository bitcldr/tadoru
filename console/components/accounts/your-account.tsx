"use client"

import { useTranslation } from "react-i18next"

import { OwnPassword } from "@/components/accounts/own-password"
import { OwnTokens } from "@/components/accounts/own-tokens"
import { useSession } from "@/contexts/session"
import { rolePhrase } from "@/lib/accounts/view"

// Your account: the name and the role of the user, the form that changes
// the own password, and the tokens of the user. Every role opens it. The
// design is a draft in docs/04-server/05-accounts.md.
export function YourAccount() {
  const { t } = useTranslation()
  const session = useSession()
  // The dashboard layout shows no page without a session. The check on null
  // is there for the type only.
  if (!session) return null
  const { id, user, role } = session.identity
  const word = rolePhrase(role)
  return (
    <div className="flex flex-col gap-6 px-4 py-8 md:px-8">
      <header className="flex flex-col gap-1">
        <h1 className="text-2xl font-semibold">{t("yourAccount.title")}</h1>
        <p className="text-muted-foreground text-sm">
          {t("yourAccount.who", { name: user, role: t(word.key, word.values) })}
        </p>
      </header>
      <section className="flex flex-col gap-3" aria-labelledby="your-account-password">
        <h2 id="your-account-password" className="font-medium">
          {t("yourAccount.password")}
        </h2>
        <OwnPassword id={id} user={user} />
      </section>
      <OwnTokens id={id} />
    </div>
  )
}
