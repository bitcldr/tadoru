import { useCallback } from "react"

import { useNav, useNavSearch } from "@/hooks/use-nav"
import { TAB_PARAMETER, tabAddress } from "@/lib/address-tab"

// The active tab of the page, from ?tab= in the address. parse turns the
// value, or null for no parameter, into a tab of the page. useOpenTab
// changes it.
export function useAddressTab<T extends string>(parse: (value: string | null) => T): T {
  return parse(useNavSearch().get(TAB_PARAMETER))
}

// Opens a tab: it replaces the address, so Back leaves the page and does not
// walk through the tabs. Only the query string changes, so the page keeps its
// place and does not scroll to the top.
export function useOpenTab(): (id: string) => void {
  const { replace } = useNav()
  return useCallback((id: string) => replace(tabAddress(id)), [replace])
}
