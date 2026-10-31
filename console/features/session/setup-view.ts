// What the login and setup pages show about setup, from GET /api/setup.
import type { Result } from "../../lib/api/client.ts"
import type { SetupState } from "../../lib/api/setup.ts"

// "reading": the answer has not come. "unknown": the read failed, or the
// server is older than the route, so the pages show what they showed before
// the route. "needed": no administrator can log in. "new-token": the same,
// and the next start of the server writes a new setup token. "done": an
// administrator can log in.
export type SetupView = "reading" | "unknown" | "needed" | "new-token" | "done"

export function setupView(answer: Result<SetupState> | undefined): SetupView {
  if (answer === undefined) return "reading"
  if (!answer.ok) return "unknown"
  if (!answer.data.needed) return "done"
  return answer.data.token_usable === false ? "new-token" : "needed"
}
