// The tabs of Your account and of the Accounts page, and the tab of the ?tab= parameter.

export type AccountTabId = "password" | "tokens" | "sessions" | "rights"

// A tab of Your account: its id in the address, and the i18next key of its
// label.
export type AccountTab = { id: AccountTabId; label: string }

// The tabs in the order of the page. "Password" is the first tab.
export const ACCOUNT_TABS: readonly AccountTab[] = [
  { id: "password", label: "yourAccount.passwordTab" },
  { id: "tokens", label: "yourAccount.tokensTab" },
  { id: "sessions", label: "sessions.title" },
  { id: "rights", label: "rights.title" },
]

// The tab of the ?tab= parameter. No parameter, and an id that no tab has,
// give the first tab.
export function accountTab(value: string | null): AccountTabId {
  return ACCOUNT_TABS.find((tab) => tab.id === value)?.id ?? "password"
}

export type AccountsTabId = "accounts" | "groups" | "tokens" | "sessions" | "history"

// The tabs of the Accounts page, in its order.
export const ACCOUNTS_TABS: readonly { id: AccountsTabId; label: string }[] = [
  { id: "accounts", label: "accounts.title" },
  { id: "groups", label: "groups.title" },
  { id: "tokens", label: "tokens.title" },
  { id: "sessions", label: "sessions.title" },
  { id: "history", label: "accounts.history" },
]

export function accountsTab(value: string | null): AccountsTabId {
  return ACCOUNTS_TABS.find((tab) => tab.id === value)?.id ?? "accounts"
}
