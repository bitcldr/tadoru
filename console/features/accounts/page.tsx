import { useInfiniteQuery, useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { type RefObject, useMemo, useRef, useState } from "react"
import { useTranslation } from "react-i18next"

import { Page, PageHeader } from "@/components/shell/page-header"
import { PageTab } from "@/components/shell/page-tab"
import { AllSessions } from "@/features/accounts/all-sessions"
import { AccountRightsPanel } from "@/features/accounts/account-rights"
import { EditAccountDialog } from "@/features/accounts/edit-form"
import { AccountGroups } from "@/features/accounts/groups"
import { HistoryTable } from "@/features/accounts/history"
import { NewAccountDialog } from "@/features/accounts/new-form"
import { PasswordDialog } from "@/features/accounts/password-form"
import { RemoveFactorDialog } from "@/features/accounts/remove-factor"
import { AccountTable, type RowActions } from "@/features/accounts/table"
import { useEndAccountSessions } from "@/features/accounts/sessions"
import { useAccountSwitch } from "@/features/accounts/switch"
import { AccountTokenDialog } from "@/features/accounts/new-token"
import { TokenTable, useRevoke } from "@/features/accounts/tokens"
import { Ask } from "@/components/feedback/ask"
import { OlderFooter } from "@/components/feedback/older-pages"
import { Failure, Loading, PanelState, StaleProblem } from "@/components/feedback/states"
import { Button } from "@/components/ui/button"
import { Tabs, TabsContent, TabsList } from "@/components/ui/tabs"
import { useSession } from "@/contexts/session"
import { pagesHistory } from "@/features/accounts/paging"
import {
  accountHistoryQuery,
  accountsQuery,
  groupsQuery,
  removeChange,
  seqOf,
  sessionsQuery,
  tokensQuery,
} from "@/features/accounts/reads"
import { ACCOUNTS_TABS, accountsTab } from "@/features/accounts/tabs"
import { useQuestion } from "@/features/accounts/use-question"
import { accountRows, hasAdminRights, historyRows, tokenRows } from "@/features/accounts/view"
import { useAddressTab, useOpenTab } from "@/hooks/use-address-tab"
import type { AccountRow } from "@/lib/api/accounts"
import { keys, restartPages } from "@/lib/api/keys"
import { failed, saved } from "@/lib/feedback/toast"
import { pagesLoaded } from "@/lib/older-pages"

// The Accounts page of an admin, in five tabs: the accounts with "New account" and the menu of each
// row, the groups of accounts, the tokens of every account with "Revoke", the sessions of every account with "End session",
// and the history of the accounts. The page does not poll. It reads the five lists on open, on "Read
// again" and after each change, and the panels stay mounted, so a switch of tab reads nothing.
// "Load older changes" adds the page below the history.
export function Accounts() {
  const { t } = useTranslation()
  const me = useSession()?.identity.id ?? ""
  // A failed read keeps the rows that the page had, with its problem.
  const client = useQueryClient()
  const accountsRead = useQuery(accountsQuery())
  const tokens = useQuery(tokensQuery())
  const history = useInfiniteQuery(accountHistoryQuery())
  const { data: sessions, isFetching: readingSessions, refetch: sessionsAgain } = useQuery(sessionsQuery("all"))
  const { data: groups, isFetching: readingGroups, refetch: groupsAgain } = useQuery(groupsQuery())
  const readingHistory = history.isFetching && !history.isFetchingNextPage
  const reading = accountsRead.isFetching || tokens.isFetching || readingGroups || readingSessions || readingHistory
  const accounts = accountsRead.data
  const rows = useMemo(() => (accounts ? accountRows(accounts, me) : null), [accounts, me])
  // A token names its account by id. Until the accounts arrive, it shows
  // the id.
  const { data: tokenList, dataUpdatedAt: tokensAt } = tokens
  const tokenViews = useMemo(
    () => (tokenList ? tokenRows(tokenList, accounts ?? [], tokensAt) : null),
    [tokenList, accounts, tokensAt],
  )
  // "Read again" and each change read the first page again, with its rows
  // on the screen, and the older pages go. A failed older page keeps the
  // rows loaded, with its problem.
  const { data: pages, error: historyError, isFetchNextPageError } = history
  const historyList = useMemo(() => {
    if (pages === undefined) return null
    const paged = pagesHistory(pages.pages[0] ?? [])
    return pagesLoaded(pages.pages, seqOf, paged, isFetchNextPageError ? historyError : null)
  }, [pages, historyError, isFetchNextPageError])
  const changes = historyList?.rows ?? null
  const historyViews = useMemo(() => (changes ? historyRows(changes) : null), [changes])

  // A change can touch every list: a removed account takes its tokens and its sessions with it, and
  // each change adds a row to the history.
  const { refetch: accountsAgain } = accountsRead
  const { refetch: tokensAgain } = tokens
  const historyAgain = () => void restartPages(client, { queryKey: keys.accountHistory, exact: true })
  const readAgain = () => {
    void accountsAgain()
    void groupsAgain()
    void tokensAgain()
    void sessionsAgain()
    historyAgain()
  }

  // The form drawer or the question that is open, by the id of its account.
  const [making, setMaking] = useState(false)
  const [editing, setEditing] = useState<string | null>(null)
  const [showingRights, setShowingRights] = useState<string | null>(null)
  const [settingPassword, setSettingPassword] = useState<string | null>(null)
  const [removingFactor, setRemovingFactor] = useState<string | null>(null)
  const [tokenFor, setTokenFor] = useState<string | null>(null)
  const byId = (id: string | null) => (id === null ? null : (accounts?.find((account) => account.id === id) ?? null))
  // The tabs that take the focus.
  const accountsTabRef = useRef<HTMLButtonElement>(null)
  const tokensTab = useRef<HTMLButtonElement>(null)
  const groupsTab = useRef<HTMLButtonElement>(null)
  const sessionsTab = useRef<HTMLButtonElement>(null)
  const endAll = useEndAccountSessions(accountsTabRef)
  const power = useAccountSwitch(accountsTabRef)
  // The tokens and the sessions of the account end with it. The server
  // refuses to remove the last administrator who can log in.
  const { mutateAsync: sendRemove } = useMutation(removeChange())
  const remove = useQuestion<AccountRow>({
    tab: accountsTabRef,
    send: async ({ id, name }) => {
      const answer = await sendRemove(id)
      if (answer.ok) saved(t("accounts.removed", { name }))
      else failed(answer.problem, t)
      return answer
    },
  })
  // The account whose sessions the tab "Sessions" shows, or null for every account.
  const [only, setOnly] = useState<string | null>(null)
  // How many times "Show sessions" opened the tab.
  const [starts, setStarts] = useState(0)
  const tabRefs: Partial<Record<string, RefObject<HTMLButtonElement | null>>> = {
    accounts: accountsTabRef,
    groups: groupsTab,
    tokens: tokensTab,
    sessions: sessionsTab,
  }
  const active = useAddressTab(accountsTab)
  const openTab = useOpenTab()
  // An admin revokes the token of any account.
  const revoke = useRevoke(tokensTab)
  const busy = remove.busy || endAll.busy || power.busy || revoke.busy

  const actions: RowActions = {
    onEdit: setEditing,
    onRights: setShowingRights,
    onPassword: setSettingPassword,
    onRemoveFactor: setRemovingFactor,
    onNewToken: setTokenFor,
    onSessions: (id) => {
      setOnly(id)
      setStarts((count) => count + 1)
      openTab("sessions")
    },
    sessionsTab,
    onEndSessions: (id) => {
      const count = sessions?.filter((each) => each.account === id).length ?? null
      endAll.ask({ id, name: byId(id)?.name ?? id, count })
    },
    onSwitch: (id, off) => {
      const account = byId(id)
      if (account === null) return
      if (off) power.turnOff(account)
      else power.turnOn(account, hasAdminRights(account, groups))
    },
    onRemove: (id) => {
      const account = byId(id)
      if (account) remove.ask(account)
    },
    waiting: reading || busy,
  }

  let body: React.ReactNode
  if (rows === null) {
    body =
      accountsRead.error && !reading ? (
        <Failure problem={accountsRead.error} onRetry={readAgain} busy={reading} />
      ) : (
        <Loading rows={4} className="h-10" />
      )
  } else {
    // The list always holds the account of the admin who reads it, so it
    // is never empty.
    body = (
      <>
        <StaleProblem problem={accountsRead.error} />
        <AccountTable rows={rows} actions={actions} />
      </>
    )
  }

  return (
    <Page>
      <PageHeader
        title={t("accounts.title")}
        about={t("accounts.intro")}
        actions={
          <Button variant="outline" size="sm" disabled={reading || busy} onClick={readAgain}>
            {t("accounts.readAgain")}
          </Button>
        }
      />
      <Tabs value={active} onValueChange={(value) => openTab(String(value))} className="gap-6">
        {/* On a phone the list scrolls sideways in its own box. */}
        <div className="-m-1 overflow-x-auto p-1">
          <TabsList aria-label={t("accounts.tabs")}>
            {ACCOUNTS_TABS.map((tab) => (
              <PageTab key={tab.id} value={tab.id} ref={tabRefs[tab.id]}>
                {t(tab.label)}
              </PageTab>
            ))}
          </TabsList>
        </div>
        <TabsContent value="accounts" keepMounted className="flex flex-col gap-3">
          <div className="flex justify-end">
            <Button size="sm" disabled={rows === null} onClick={() => setMaking(true)}>
              {t("accounts.new")}
            </Button>
          </div>
          {body}
        </TabsContent>
        <TabsContent value="groups" keepMounted>
          <AccountGroups tab={groupsTab} waiting={reading || busy} />
        </TabsContent>
        <TabsContent value="tokens" keepMounted className="flex flex-col gap-3">
          <StaleProblem problem={tokenViews ? tokens.error : null} />
          <PanelState
            panel={{ data: tokenViews, problem: tokens.error }}
            retry={{ onRetry: () => void tokensAgain(), busy: tokens.isFetching }}
            loadingRows={2}
            loadingClass="h-10"
            empty={{ when: (list) => list.length === 0, text: t("tokens.empty") }}
          >
            {(list) => <TokenTable rows={list} onRevoke={revoke.ask} waiting={reading || busy} />}
          </PanelState>
        </TabsContent>
        <TabsContent value="sessions" keepMounted>
          <AllSessions
            accounts={accounts ?? []}
            only={byId(only)?.id ?? null}
            onShowAll={() => setOnly(null)}
            start={starts}
            tab={sessionsTab}
            waiting={reading || busy}
          />
        </TabsContent>
        <TabsContent value="history" keepMounted className="flex flex-col gap-3">
          <StaleProblem problem={historyViews && history.isRefetchError ? historyError : null} />
          <PanelState
            panel={{ data: historyViews, problem: isFetchNextPageError ? null : historyError }}
            retry={{ onRetry: historyAgain, busy: readingHistory }}
            loadingRows={4}
            loadingClass="h-10"
            empty={{ when: (list) => list.length === 0, text: t("accounts.historyEmpty") }}
          >
            {(list) => (
              <>
                <HistoryTable rows={list} />
                {historyList ? (
                  <OlderFooter
                    list={historyList}
                    loading={history.isFetchingNextPage || readingHistory}
                    onMore={() => void history.fetchNextPage({ cancelRefetch: false })}
                    words={{ more: t("accounts.historyOlder"), end: t("accounts.historyOldest") }}
                  />
                ) : null}
              </>
            )}
          </PanelState>
        </TabsContent>
      </Tabs>
      <NewAccountDialog open={making} onOpenChange={setMaking} />
      <EditAccountDialog account={byId(editing)} onClose={() => setEditing(null)} />
      <AccountRightsPanel
        account={byId(showingRights)}
        onClose={() => setShowingRights(null)}
        tab={accountsTabRef}
        gone={showingRights !== null && byId(showingRights) === null}
      />
      <PasswordDialog account={byId(settingPassword)} onClose={() => setSettingPassword(null)} />
      <RemoveFactorDialog account={byId(removingFactor)} tab={accountsTabRef} onClose={() => setRemovingFactor(null)} />
      <AccountTokenDialog account={byId(tokenFor)} tab={accountsTabRef} onClose={() => setTokenFor(null)} />
      {remove.asked ? (
        <Ask
          {...remove.question}
          question={t("accounts.removeTitle", { name: remove.asked.name })}
          description={t("accounts.removeDescription")}
          action={t("accounts.removeAction")}
        />
      ) : null}
      {endAll.dialog}
      {power.dialog}
      {revoke.dialog}
    </Page>
  )
}
