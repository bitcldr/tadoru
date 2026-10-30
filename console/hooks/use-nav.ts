import { useLocation, useNavigate } from "@tanstack/react-router"
import { useCallback, useMemo } from "react"

import { hrefTarget } from "@/lib/nav-target"

export type Nav = {
  // Opens the address, and adds it to the history of the browser.
  push: (href: string) => void
  // Opens the address in place of the current one in the history.
  replace: (href: string) => void
  // The path of the current address, such as "/settings/dns/".
  pathname: string
}

// The moves of the console. Every file moves through this hook, so a change
// of the router changes only this file and components/nav/link.tsx
// (docs/01-foundation/06-single-page-app.md). push and replace stay the same
// from render to render. An address can hold a query string, such as the
// login page with ?next=. A move that changes only the query string keeps the
// place of the page (hrefTarget in lib/nav-target.ts).
export function useNav(): Nav {
  const navigate = useNavigate()
  const pathname = useLocation({ select: (location) => location.pathname })
  const push = useCallback((href: string) => void navigate(hrefTarget(href, window.location.href)), [navigate])
  const replace = useCallback(
    (href: string) => void navigate({ ...hrefTarget(href, window.location.href), replace: true }),
    [navigate],
  )
  return { push, replace, pathname }
}

// The query string of the current address, from the router.
export function useNavSearch(): URLSearchParams {
  const search = useLocation({ select: (location) => location.searchStr })
  return useMemo(() => new URLSearchParams(search), [search])
}
