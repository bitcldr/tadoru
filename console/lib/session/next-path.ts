// Reads next from the address of the login page, and gives the page to open
// after login. Only a page of the page map is kept: the paths of the
// navigation, and Your account. Any other value becomes "/". So another
// origin, a path that starts with "//", and a path with a query or a "..",
// can never be opened from a link to the login page.
import { navigation } from "../navigation.ts"

export const ACCOUNT_PATH = "/account/"

const PAGES = new Set([...navigation.flatMap((group) => group.items.map((item) => item.path)), ACCOUNT_PATH])

export function nextPath(value: string | null | undefined): string {
  if (!value) return "/"
  const path = value.endsWith("/") ? value : `${value}/`
  return PAGES.has(path) ? path : "/"
}
