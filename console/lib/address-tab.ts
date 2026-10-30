// The tab of a page in the address: ?tab=<id>. The settings pages and Your
// account keep their active tab there, so a reload or a link keeps it.
// useOpenTab of hooks/use-address-tab.ts opens a tab.

// The name of the parameter that holds the tab.
export const TAB_PARAMETER = "tab"

// The address of the tab, relative to the page.
export function tabAddress(id: string): string {
  return `?${TAB_PARAMETER}=${id}`
}
