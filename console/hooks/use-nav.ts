"use client"

import { usePathname, useRouter, useSearchParams } from "next/navigation"
import { useCallback } from "react"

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
// from render to render.
export function useNav(): Nav {
  const router = useRouter()
  const pathname = usePathname()
  const push = useCallback((href: string) => router.push(href), [router])
  const replace = useCallback((href: string) => router.replace(href), [router])
  return { push, replace, pathname }
}

// The query string of the current address. It is a hook of its own, because
// the static export needs a Suspense boundary around each caller, and only
// the pages that read the query string have one.
export function useNavSearch(): URLSearchParams {
  return useSearchParams()
}
