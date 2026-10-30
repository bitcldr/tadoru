import { useLinkProps } from "@tanstack/react-router"
import type { ComponentProps, ForwardedRef, MouseEvent } from "react"

import { hrefTarget, movesInConsole } from "@/lib/nav-target"

export type NavLinkProps = Omit<ComponentProps<"a">, "href" | "download"> & {
  href: string
  // Runs before a move inside the console, after the onClick of the caller.
  // It does not run for a click with Ctrl, Cmd or Shift, for a middle click,
  // or for a link with target="_blank". A call of preventDefault stops only
  // the move inside the console. The leave guard uses it through guardLink.
  onNavigate?: (event: { preventDefault: () => void }) => void
}

// A link to a page of the console. Every link of the console goes through
// this one, so a change of the router changes only this file and
// hooks/use-nav.ts (docs/01-foundation/06-single-page-app.md). The router
// marks an active link with aria-current="page", a class and data-status.
// The link keeps the aria-current and the class of the caller instead, so the
// sidebar can say that Zones is the parent of the page of a zone.
export function NavLink({
  href,
  onNavigate,
  onClick,
  ref,
  className,
  children,
  "aria-current": current,
  ...props
}: NavLinkProps) {
  function click(event: MouseEvent<HTMLAnchorElement>) {
    onClick?.(event)
    if (event.defaultPrevented || !onNavigate) return
    if (!movesInConsole(event, props)) return
    // The default of a plain click is a load of the page, so a stop of the
    // move stops both.
    onNavigate({ preventDefault: () => event.preventDefault() })
  }
  const link = useLinkProps(
    { ...hrefTarget(href, window.location.href), ...props, onClick: click },
    ref as ForwardedRef<Element> | undefined,
  )
  return (
    <a {...link} className={className} aria-current={current} data-status={undefined}>
      {children}
    </a>
  )
}
