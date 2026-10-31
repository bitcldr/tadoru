// The tabs of Your account, and the tab of the ?tab= parameter. The design
// is in docs/04-server/05-accounts.md, under "Your account".

export type AccountTabId = "password" | "tokens"

// A tab of Your account: its id in the address, and the i18next key of its
// label.
export type AccountTab = { id: AccountTabId; label: string }

// The tabs in the order of the page. "Password" is the first tab.
export const ACCOUNT_TABS: readonly AccountTab[] = [
  { id: "password", label: "yourAccount.password" },
  { id: "tokens", label: "yourAccount.tokensTab" },
]

// The tab of the ?tab= parameter. No parameter, and an id that no tab has,
// give the first tab.
export function accountTab(value: string | null): AccountTabId {
  return ACCOUNT_TABS.find((tab) => tab.id === value)?.id ?? "password"
}
