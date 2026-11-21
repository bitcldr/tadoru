// The stand-ins of a rendered page test of a list page: the address of the router, the links, the
// session and the leave guard. A test file names them in its vi.mock calls, which run before its
// imports, so each factory loads this file itself:
//
//   vi.mock("@tanstack/react-router", async (original) =>
//     (await import("../../page-mocks.tsx")).router(await original()))
//   vi.mock("@/components/nav/link", () => import("../../page-mocks.tsx"))
//   vi.mock("@/contexts/session", () => import("../../page-mocks.tsx"))
//   vi.mock("@/contexts/unsaved", () => import("../../page-mocks.tsx"))
//
// The test file imports `address` and `session` from this file too, and gets the same module.
import { type AnchorHTMLAttributes, type ReactNode, useSyncExternalStore } from "react"
import { vi } from "vitest"

import type { Role } from "@/lib/session/store"

import { type Call, stubFetch } from "./helpers.ts"

// The query string of the address. navigate() moves it after the click, in a task of its own, as
// a navigation does.
const listeners = new Set<() => void>()
let search: Record<string, string> = {}
export const address = {
  get: () => search,
  reset: () => {
    search = {}
  },
  subscribe: (listener: () => void) => {
    listeners.add(listener)
    return () => listeners.delete(listener)
  },
  move: (next: Record<string, string>) =>
    setTimeout(() => {
      search = next
      for (const listener of listeners) listener()
    }, 0),
}

// useNavigate and useSearch of the router on the address above. The rest is the router itself.
export function router<T extends object>(original: T) {
  return {
    ...original,
    useNavigate: () => (options: { search?: Record<string, string> }) => {
      address.move(options.search ?? {})
      return Promise.resolve()
    },
    useSearch: (options?: { select?: (search: Record<string, string>) => unknown }) => {
      const now = useSyncExternalStore(address.subscribe, address.get)
      return options?.select ? options.select(now) : now
    },
  }
}

// NavLink of components/nav/link.tsx: a plain link to the path and its query string. It passes
// on the other props of an anchor, such as onClick and aria-label, and drops the props of the
// router. A click runs onClick and moves nowhere, because no router is mounted.
type LinkProps = Omit<AnchorHTMLAttributes<HTMLAnchorElement>, "href"> & {
  children: ReactNode
  to: string
  search?: Record<string, string>
  params?: unknown
  hash?: string
  replace?: boolean
  resetScroll?: boolean
  activeOptions?: unknown
}
const ROUTER_PROPS = new Set(["params", "hash", "replace", "resetScroll", "activeOptions"])
export function NavLink(props: LinkProps) {
  const { children, to, search: query, onClick, ...rest } = props
  const anchor: AnchorHTMLAttributes<HTMLAnchorElement> = Object.fromEntries(
    Object.entries(rest).filter(([key]) => !ROUTER_PROPS.has(key)),
  )
  const after = query === undefined ? "" : `?${new URLSearchParams(query).toString()}`
  return (
    <a
      {...anchor}
      href={`${to}${after}`}
      onClick={(event) => {
        event.preventDefault()
        onClick?.(event)
      }}
    >
      {children}
    </a>
  )
}

// The session of contexts/session.tsx: an account of the role of `session.role`, admin by default.
export const session = { role: "admin" as Role }
export const useSession = () => ({ identity: { name: "someone", role: session.role } })

// The leave guard of contexts/unsaved.tsx sits on the router, which these tests do not mount.
export const useUnsaved = () => undefined

// A stub of fetch in place of the global one: `answer` takes each call, with its method, its path
// and its body as text. It gives the calls.
export function serve(answer: (call: { method: string; url: string; body: string }) => Response): Call[] {
  const net = stubFetch(() => {
    const call = net.calls.at(-1)
    return answer({ method: call?.init.method ?? "", url: call?.url ?? "", body: String(call?.init.body ?? "") })
  })
  vi.stubGlobal("fetch", net.send)
  return net.calls
}

// The name of the element that holds the focus: its label, or else its text.
export const focused = () =>
  document.activeElement?.getAttribute("aria-label") ?? document.activeElement?.textContent ?? null
