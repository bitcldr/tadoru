// Where the dashboard sends a visitor without a session. After the user logs
// out, the login page opens with no next. Otherwise next holds the current
// page, so the user comes back to it after login.
import { LOGIN_PATH } from "../navigation.ts"
import type { EndReason } from "./store.ts"

export function loginAddress(pathname: string, reason: EndReason): string {
  if (reason === "logout") return LOGIN_PATH
  return `${LOGIN_PATH}?next=${encodeURIComponent(pathname)}`
}
