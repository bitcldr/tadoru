"use client"

import Link from "next/link"
import type { ComponentProps } from "react"

export type NavLinkProps = Omit<ComponentProps<"a">, "href"> & {
  href: string
  // Runs before a move inside the console, after the onClick of the caller.
  // It does not run for a click with Ctrl, Cmd or Shift, for a middle click,
  // or for a link with target="_blank" or download. A call of
  // preventDefault stops only the move inside the console. The leave guard
  // uses it through guardLink.
  onNavigate?: (event: { preventDefault: () => void }) => void
}

// A link to a page of the console. Every link of the console goes through
// this one, so a change of the router changes only this file and
// hooks/use-nav.ts (docs/01-foundation/06-single-page-app.md).
export function NavLink({ href, ...props }: NavLinkProps) {
  return <Link href={href} {...props} />
}
