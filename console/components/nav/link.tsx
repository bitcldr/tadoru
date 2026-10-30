import { type LinkComponent, type LinkComponentProps, useLinkProps } from "@tanstack/react-router"
import type { ForwardedRef } from "react"

// A typed link to a page of the console, with the target of the router:
// { to, params?, search? }. The router leaves a click with Ctrl, Cmd or Shift,
// a middle click, and a link with target="_blank" to the browser. The leave
// guard asks through the router, so a link needs no handler of its own.
//
// The Link of the router marks an active link with aria-current="page", the
// class "active" and data-status, and its aria-current wins over the one of
// the caller. This link draws the same <a>, but keeps the aria-current and
// the class of the caller, so the sidebar can say that Zones is the parent of
// the page of a zone. eslint.config.mjs refuses the Link of the router in
// every other file.
function Anchor({ ref, className, children, "aria-current": current, ...options }: LinkComponentProps<"a">) {
  const link = useLinkProps(options, ref as ForwardedRef<Element> | undefined)
  return (
    <a {...link} className={className} aria-current={current} data-status={undefined}>
      {typeof children === "function" ? children({ isActive: link["aria-current"] === "page" }) : children}
    </a>
  )
}

// The type of the Link of the router, so each target is checked against the
// route table. createLink of the router gives its result the same type.
export const NavLink = Anchor as LinkComponent<"a">
