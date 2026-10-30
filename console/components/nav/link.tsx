import { useLinkProps } from "@tanstack/react-router"
import type { ComponentProps, ForwardedRef } from "react"

import { hrefTarget } from "@/lib/nav-target"

export type NavLinkProps = Omit<ComponentProps<"a">, "href" | "download"> & {
  href: string
}

// A link to a page of the console. Every link of the console goes through
// this one, so a change of the router changes only this file and
// hooks/use-nav.ts (docs/01-foundation/06-single-page-app.md). The router
// leaves a click with Ctrl, Cmd or Shift, a middle click, and a link with
// target="_blank" to the browser. The leave guard asks through the router, so
// a link needs no handler of its own. The router marks an active link with
// aria-current="page", a class and data-status. The link keeps the
// aria-current and the class of the caller instead, so the sidebar can say
// that Zones is the parent of the page of a zone.
export function NavLink({ href, ref, className, children, "aria-current": current, ...props }: NavLinkProps) {
  const link = useLinkProps(
    { ...hrefTarget(href, window.location.href), ...props },
    ref as ForwardedRef<Element> | undefined,
  )
  return (
    <a {...link} className={className} aria-current={current} data-status={undefined}>
      {children}
    </a>
  )
}
