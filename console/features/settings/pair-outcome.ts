// What the page does with the answer of a change of the PKCS #12 file with its password, as a pure
// function, so a test holds each row of the table of answers. It never sees the password: the
// answer holds none.

import type { Result } from "../../lib/api/client.ts"
import { BAD_BODY_PROBLEM_TYPE, NETWORK_PROBLEM_TYPE, type Problem } from "../../lib/api/problem.ts"
import type { Pkcs12Changed } from "../../lib/api/secrets.ts"
import { restartNotices } from "../../lib/drafts/outcome.ts"
import type { Notice } from "../../lib/feedback/toast.ts"
import type { Phrase } from "../../lib/phrase.ts"

// The two inputs of the drawer.
export type PairField = "file" | "password"

// What shows in the drawer that stays open. "server": the words of the server under an input,
// after the words of the console in `lead` where it has them.
// "phrase": the words of the console, under an input where `field` names one, else under both, with
// "Try again" where `retry` is true. "failure": the problem, with "Try again" where `retry` is true.
export type PairError =
  | { kind: "server"; field: PairField; problem: Problem; lead: Phrase | null }
  | { kind: "phrase"; phrase: Phrase; field: PairField | null; retry: boolean }
  | { kind: "failure"; problem: Problem; retry: boolean }

export type PairOutcome = {
  close: boolean
  // "pkcs12": the state can have changed, so node.toml, the secrets and the health read again.
  // "settings": the revision moved under the drawer, so node.toml reads again and the next try
  // sends its new tag. null: nothing changed.
  reread: "pkcs12" | "settings" | null
  notices: Notice[]
  error: PairError | null
}

const IN_PLACE = "/problems/pkcs12-in-place"
const SAME_FILE = "/problems/pkcs12-same-file"
const SUPERSEDED = "/problems/pkcs12-superseded"
const PENDING = "/problems/pkcs12-pending"
const STALE = "/problems/stale-revision"
const INVALID_SECRET = "/problems/invalid-secret"
const SECRET_TOO_LONG = "/problems/secret-too-long"
const UNWRITTEN = "/problems/secret-unwritten"
const MOVING = "/problems/configuration-moving"
const UNCERTAIN = "/problems/secret-uncertain"

const REASONS = new Set(["does_not_open", "refused", "moved"])

const phrase = (key: string, values: Phrase["values"] = {}): Phrase => ({ key, values })

const IN_FORCE: PairOutcome = {
  close: true,
  reread: "pkcs12",
  notices: [{ kind: "done", phrase: phrase("settings.pkcs12.inForce") }],
  error: null,
}

// The settings that wait for a restart of the server, as the answer of a save lists them, give the
// toast of a save after the toast of the change.
function inForce(answer: Pkcs12Changed): PairOutcome {
  return { ...IN_FORCE, notices: [...IN_FORCE.notices, ...restartNotices(answer.waits_for_restart)] }
}

export function pairOutcome(result: Result<Pkcs12Changed>): PairOutcome {
  if (result.ok) return changed(result.data)
  const { problem } = result
  // A retry of a change that took, under the tag of before: both are in force.
  if (problem.type === IN_PLACE) return IN_FORCE
  // A file that is no regular file, or that does not open with the password. The words of the
  // server end with advice for the shell, so the words of the console come first.
  if (problem.status === 422 && problem.setting === "tls_pkcs12_file") {
    return stays({ kind: "server", field: "file", problem, lead: phrase("settings.pkcs12.fileRefused") })
  }
  if (problem.type === INVALID_SECRET || problem.type === SECRET_TOO_LONG) {
    return stays({ kind: "server", field: "password", problem, lead: null })
  }
  if (problem.type === SAME_FILE) return stays(words("sameFile", "file", false))
  if (problem.type === STALE) return stays(words("stale", null, true), "settings")
  // A revision landed after the check of the server, so the tag of the page is old too.
  if (problem.type === MOVING) return stays(words("unwritten", null, true), "settings")
  if (problem.type === UNWRITTEN) return stays(words("unwritten", null, true))
  if (problem.type === PENDING) return stays(words("pending", null, true), "pkcs12")
  if (problem.type === SUPERSEDED) return stays(words("superseded", null, false), "pkcs12")
  // The server, or the network, does not say whether the change took. The same file and password
  // again answer that both are in force, so the button of the form asks.
  if (problem.type === UNCERTAIN || problem.type === NETWORK_PROBLEM_TYPE || problem.type === BAD_BODY_PROBLEM_TYPE) {
    return stays(words("unknown", null, false), "pkcs12")
  }
  // Another refusal of the change, such as a setting that cannot go with the file: the same
  // request gets the same answer.
  return stays({ kind: "failure", problem, retry: problem.status !== 422 })
}

// The toast of a change that took: with a revision where it made one, and the reason of a failed
// reload on its second line. Then the toast of the settings that wait for a restart, as after a save.
function changed(answer: Pkcs12Changed): PairOutcome {
  if (answer.command === undefined || answer.command === null) return inForce(answer)
  const done = { close: true, reread: "pkcs12" as const, error: null }
  const waits = restartNotices(answer.waits_for_restart)
  if (answer.reload !== "failed") {
    const key = answer.reload === "served" ? "settings.pkcs12.saved.served" : "settings.pkcs12.saved.other"
    return { ...done, notices: [{ kind: "saved", phrase: phrase(key), revision: answer.revision }, ...waits] }
  }
  const reason = answer.reason ?? null
  const description =
    reason === null
      ? undefined
      : REASONS.has(reason)
        ? phrase(`settings.secret.reason.${reason}`)
        : phrase("settings.secret.reason.other", { reason })
  const notice: Notice = {
    kind: "warning",
    phrase: phrase("settings.pkcs12.saved.failed"),
    ...(description ? { description } : {}),
  }
  return { ...done, notices: [notice, ...waits] }
}

function words(key: string, field: PairField | null, retry: boolean): PairError {
  return { kind: "phrase", phrase: phrase(`settings.pkcs12.${key}`), field, retry }
}

function stays(error: PairError, reread: PairOutcome["reread"] = null): PairOutcome {
  return { close: false, reread, notices: [], error }
}
