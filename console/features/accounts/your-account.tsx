import { useRef } from "react"
import { useTranslation } from "react-i18next"

import { Page, PageHeader } from "@/components/shell/page-header"
import { OwnPassword } from "@/features/accounts/own-password"
import { OwnRights } from "@/features/accounts/rights-sum"
import { OwnSessions } from "@/features/accounts/own-sessions"
import { OwnTokens } from "@/features/accounts/own-tokens"
import { PageTab } from "@/components/shell/page-tab"
import { Tabs, TabsContent, TabsList } from "@/components/ui/tabs"
import { useSession } from "@/contexts/session"
import { hasNoRight } from "@/lib/session/rights"
import { useAddressTab, useOpenTab } from "@/hooks/use-address-tab"
import { ACCOUNT_TABS, accountTab } from "@/features/accounts/tabs"
import { rolePhrase } from "@/features/accounts/view"

// Your account: the name and the role of the user, then four tabs. "Password"
// holds the form that changes the own password, "Tokens" holds the tokens of
// the user, "Sessions" holds the places where the user is logged in,
// and "Rights" says what the user can do and what gives it. Every account opens it. An account with no right sees no other page, so a line says
// who can give it one.
export function YourAccount() {
  const { t } = useTranslation()
  const session = useSession()
  // The dashboard layout shows no page without a session. The check on null
  // is there for the type only.
  if (!session) return null
  const { id, user, role } = session.identity
  const word = rolePhrase(role)
  return (
    <Page>
      <PageHeader
        title={t("yourAccount.title")}
        about={
          <>
            <p>{t("yourAccount.who", { name: user, role: t(word.key, word.values) })}</p>
            {hasNoRight(session) ? <p className="mt-1">{t("shell.askForRights")}</p> : null}
          </>
        }
      />
      <AccountTabs id={id} user={user} />
    </Page>
  )
}

// The four tabs. The active tab is ?tab= in the address, so a reload keeps
// it. The panels stay mounted, so a switch of tab keeps what the user typed
// and does not read the lists again.
function AccountTabs({ id, user }: { id: string; user: string }) {
  const { t } = useTranslation()
  const active = useAddressTab(accountTab)
  const openTab = useOpenTab()
  // The tabs that take the focus.
  const tokensTab = useRef<HTMLButtonElement>(null)
  const sessionsTab = useRef<HTMLButtonElement>(null)
  const tabRefs = { password: undefined, tokens: tokensTab, sessions: sessionsTab, rights: undefined }
  return (
    <Tabs value={active} onValueChange={(value) => openTab(String(value))} className="gap-6">
      <TabsList aria-label={t("yourAccount.tabs")}>
        {ACCOUNT_TABS.map((tab) => (
          <PageTab key={tab.id} value={tab.id} ref={tabRefs[tab.id]}>
            {t(tab.label)}
          </PageTab>
        ))}
      </TabsList>
      <TabsContent value="password" keepMounted>
        <OwnPassword id={id} user={user} />
      </TabsContent>
      <TabsContent value="tokens" keepMounted>
        <OwnTokens id={id} tab={tokensTab} />
      </TabsContent>
      <TabsContent value="sessions" keepMounted>
        <OwnSessions id={id} tab={sessionsTab} />
      </TabsContent>
      <TabsContent value="rights" keepMounted>
        <OwnRights id={id} />
      </TabsContent>
    </Tabs>
  )
}
