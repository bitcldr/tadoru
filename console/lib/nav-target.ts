// The rules of the links and the moves of the console, for the router of
// the single-page app (docs/01-foundation/06-single-page-app.md).

// The search of an address as plain text. Each value is a string, as it is
// in the address. The default of the router reads a value as JSON where it
// can, so ?revision=42 would give the number 42.
export type Search = Record<string, string>

// Reads the query string, with or without its "?". A key that is there twice
// keeps its last value.
export function parseSearch(text: string): Search {
  return Object.fromEntries(new URLSearchParams(text))
}

// Writes the query string, with its "?", or "" for no key. A value that is
// not a string, or undefined, is left out, because no page writes one.
export function stringifySearch(search: Record<string, unknown>): string {
  const pairs = Object.entries(search)
    .filter((pair): pair is [string, string] => typeof pair[1] === "string")
    .map(([key, value]) => `${encodeURIComponent(key)}=${encodeURIComponent(value)}`)
  return pairs.length > 0 ? `?${pairs.join("&")}` : ""
}

// The target of the router for an address of the console, such as
// "/cache/?name=a%20b". base is the current address, so "?tab=x" stays on
// the same page. The router scrolls to the top after a move. resetScroll is
// false when only the query string changes, such as a tab or a filter, so
// the page keeps its place.
export function hrefTarget(href: string, base: string): { to: string; search: Search; resetScroll: boolean } {
  const url = new URL(href, base)
  return {
    to: url.pathname,
    search: Object.fromEntries(url.searchParams),
    resetScroll: url.pathname !== new URL(base).pathname,
  }
}

// The keys of a click that decide whether the console makes the move
// itself. A mouse event of React has them.
export type Click = { button: number; ctrlKey: boolean; metaKey: boolean; shiftKey: boolean; altKey: boolean }

// True when the click moves inside the console: button 0, no modifier key,
// and a link with no target other than _self. A click with Ctrl, Cmd or
// Shift, or a middle click, opens a tab or a window of the browser. A link
// of the console has no download attribute.
export function movesInConsole(click: Click, link: { target?: string | undefined }): boolean {
  const modified = click.ctrlKey || click.metaKey || click.shiftKey || click.altKey
  const self = link.target === undefined || link.target === "" || link.target === "_self"
  return click.button === 0 && !modified && self
}

// The path with its last "/", for a path typed without it, such as
// /settings/dns. null when the path keeps its form: it ends in "/", or its
// last part holds a ".", such as /nothing.txt. The server answers such a path
// with 404.html, as a file that is missing, so the address stays as the user
// typed it (crates/console-files/src/files.rs of the server).
export function withLastSlash(pathname: string): string | null {
  if (pathname.endsWith("/")) return null
  const last = pathname.slice(pathname.lastIndexOf("/") + 1)
  return last.includes(".") ? null : `${pathname}/`
}
