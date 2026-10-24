// The tab of a page in the address: ?tab=<id>. The settings pages and Your
// account keep their active tab there, so a reload or a link keeps it.

// The name of the parameter that holds the tab.
export const TAB_PARAMETER = "tab"

// The address of the tab, relative to the page.
export function tabAddress(id: string): string {
  return `?${TAB_PARAMETER}=${id}`
}

// Puts the tab into the address with replaceState, which Next.js keeps in
// step with useSearchParams. Back then leaves the page, and does not walk
// through the tabs. A test gives its own history.
export function openTab(id: string, history: Pick<History, "replaceState"> = window.history): void {
  history.replaceState(null, "", tabAddress(id))
}
