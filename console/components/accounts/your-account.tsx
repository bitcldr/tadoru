"use client"

import { Suspense } from "react"
import { useTranslation } from "react-i18next"

import { OwnPassword } from "@/components/accounts/own-password"
import { OwnTokens } from "@/components/accounts/own-tokens"
import { Loading } from "@/components/feedback/states"
import { PageTab } from "@/components/shell/page-tab"
import { Tabs, TabsContent, TabsList } from "@/components/ui/tabs"
import { useSession } from "@/contexts/session"
import { useAddressTab } from "@/hooks/use-address-tab"
import { openTab } from "@/lib/address-tab"
import { ACCOUNT_TABS, accountTab } from "@/lib/accounts/tabs"
import { rolePhrase } from "@/lib/accounts/view"

// Your account: the name and the role of the user, then two tabs. "Password"
// holds the form that changes the own password, and "Tokens" holds the
// tokens of the user. Every role opens it. The design is a draft in
// docs/04-server/05-accounts.md.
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
      {/* The static export needs a Suspense boundary around useSearchParams. */}
      <Suspense fallback={<Loading rows={3} className="h-12 max-w-3xl" />}>
        <AccountTabs id={id} user={user} />
      </Suspense>
    </div>
  )
}

// The two tabs. The active tab is ?tab= in the address, so a reload keeps
// it. Both panels stay mounted, so a switch of tab keeps what the user typed
// and does not read the tokens again.
function AccountTabs({ id, user }: { id: string; user: string }) {
  const { t } = useTranslation()
  const active = useAddressTab(accountTab)
  return (
    <Tabs value={active} onValueChange={(value) => openTab(String(value))} className="gap-6">
      <TabsList aria-label={t("yourAccount.tabs")}>
        {ACCOUNT_TABS.map((tab) => (
          <PageTab key={tab.id} value={tab.id}>
            {t(tab.label)}
          </PageTab>
        ))}
      </TabsList>
      <TabsContent value="password" keepMounted>
        <OwnPassword id={id} user={user} />
      </TabsContent>
      <TabsContent value="tokens" keepMounted>
        <OwnTokens id={id} />
      </TabsContent>
    </Tabs>
  )
}
