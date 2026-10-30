import { useNavigate, useSearch } from "@tanstack/react-router"
import { useCallback } from "react"

// The active tab of the page, from ?tab= in the address. The settings pages,
// Rules and Your account keep it there, so a reload or a link keeps it.
// parse turns the value, or null for no parameter, into a tab of the page.
// useOpenTab changes it.
export function useAddressTab<T extends string>(parse: (value: string | null) => T): T {
  return parse(useSearch({ strict: false, select: (search) => search.tab ?? null }))
}

// Opens a tab: it replaces the address, so Back leaves the page and does not
// walk through the tabs. Only the query string changes, so the page keeps its
// place and does not scroll to the top. The leave guard does not ask, because
// tab is a view key (lib/leave-guard.ts).
export function useOpenTab(): (id: string) => void {
  const navigate = useNavigate()
  return useCallback(
    (id: string) => void navigate({ to: "./", search: { tab: id }, replace: true, resetScroll: false }),
    [navigate],
  )
}
