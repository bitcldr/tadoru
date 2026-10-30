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

// The keys of the query string that a route reads, each as plain text, for
// its validateSearch. A key that the address does not hold stays out, so the
// page applies its default, and a link never writes the default into the
// address. A key that the route does not read stays in the address too:
// the router keeps it, and only the page ignores it.
export function textKeys<Key extends string>(
  search: Record<string, unknown>,
  keys: readonly Key[],
): { [K in Key]?: string } {
  const kept: { [K in Key]?: string } = {}
  for (const key of keys) {
    const value = search[key]
    if (typeof value === "string") kept[key] = value
  }
  return kept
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
