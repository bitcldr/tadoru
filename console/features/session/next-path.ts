// Reads next from the address of the login page, and gives the page to open
// after login. Only a page of the page map is kept: the paths of the
// navigation and of their child pages, such as the page of one zone, and Your
// account. The query string of the page stays, so a
// link to a range, a filter or a cache name opens the same view after login.
// The fragment goes. Any other value becomes "/". So another origin, a path
// that starts with "//" or holds a "\", and a path with a "." or ".." part,
// can never be opened from a link to the login page.
import { ACCOUNT_PATH, matchesPattern, navigation } from "../../lib/navigation.ts"

// The paths and the patterns of the pages, such as /zones/$id/.
const PAGES: readonly string[] = [
  ...navigation.flatMap((group) =>
    group.items.flatMap((item) => [item.path, ...("children" in item ? item.children : [])]),
  ),
  ACCOUNT_PATH,
]

// A base that no real address has. A value that leaves it is another origin.
const BASE = "http://console.invalid"

export function nextPath(value: string | null | undefined): string {
  if (!value || !value.startsWith("/") || value.startsWith("//") || value.includes("\\")) return "/"
  let url: URL
  try {
    url = new URL(value, BASE)
  } catch {
    return "/"
  }
  if (url.origin !== BASE) return "/"
  // The parser removes "." and ".." parts. A path that it changed had one.
  const written = value.split(/[?#]/, 1)[0]
  if (url.pathname !== written) return "/"
  const path = url.pathname.endsWith("/") ? url.pathname : `${url.pathname}/`
  return PAGES.some((page) => matchesPattern(page, path)) ? `${path}${url.search}` : "/"
}
