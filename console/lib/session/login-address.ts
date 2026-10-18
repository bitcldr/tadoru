// Where the dashboard sends a visitor without a session. After the user logs
// out, the login page opens with no next. Otherwise next holds the current
// page with its query string, so the user comes back to the same view after
// login.
import { LOGIN_PATH } from "../navigation.ts"
import type { EndReason } from "./store.ts"

export function loginAddress(page: string, reason: EndReason): string {
  if (reason === "logout") return LOGIN_PATH
  return `${LOGIN_PATH}?next=${encodeURIComponent(page)}`
}
