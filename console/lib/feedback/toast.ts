// The three toasts of the console, over Sonner. Every page uses these, so
// success and failure look the same everywhere.
import type { ReactNode } from "react"
import { toast } from "sonner"

import type { Problem } from "../api/problem.ts"
import type { Phrase } from "../phrase.ts"
import { grantPhrases, problemMessage, problemText, type Translate } from "./problem-message.ts"

// A button in a toast, such as "Show in Audit". The page gives onClick,
// because lib/ cannot use the router.
export type ToastAction = {
  label: string
  onClick: () => void
}

// How many times the toasts went at once. The Toaster has it as its key, so a new one takes the place of the old one
// with every toast, and none fades out over the page of another person.
let drops = 0
const watchers = new Set<() => void>()

export const toastDrops = {
  count: () => drops,
  subscribe: (watcher: () => void) => {
    watchers.add(watcher)
    return () => void watchers.delete(watcher)
  },
}

export function dropToasts(): void {
  toast.dismiss()
  drops += 1
  for (const watcher of [...watchers]) watcher()
}

// The change worked. The message uses the verb of the button, such as
// "Changes saved". The action and the second line are optional.
export function saved(message: string, action?: ToastAction, description?: string): void {
  const options = { ...(action ? { action } : {}), ...(description ? { description } : {}) }
  if (Object.keys(options).length > 0) toast.success(message, options)
  else toast.success(message)
}

// A change that took only in part, or whose outcome is not known, such as a password saved whose
// certificate did not reload. Or a change that the server warns of, such as a zone added whose
// copy no key signs. The second line says why. The action is optional, such as "Remove
// again" after a remove whose outcome is not known. The toast gets a duration only where the caller
// gives one, as in info.
export function warned(message: string, description?: string, action?: ToastAction, duration?: number): void {
  const options = {
    ...(description ? { description } : {}),
    ...(action ? { action } : {}),
    ...(duration === undefined ? {} : { duration }),
  }
  toast.warning(message, Object.keys(options).length > 0 ? options : undefined)
}

// The change failed. The toast shows the words of the problem, and the line
// of each list that only an admin can give its reach to.
export function failed(problem: Problem, t: Translate): void {
  const { title, detail } = problemMessage(problem, t)
  const grants = grantPhrases(problem).map((grant) => t(grant.key, grant.values))
  // The detail of the server can end with no mark, so a line after it starts a new sentence.
  const lead = detail && grants.length > 0 && !/[.!?]$/.test(detail) ? `${detail}.` : detail
  const lines = [lead, ...grants].filter(Boolean)
  toast.error(title, { description: lines.length > 0 ? lines.join(" ") : undefined })
}

// A run of changes stopped at a failure. The message says what was done,
// such as "2 of 3 lists refreshed", and the words of the problem go under it.
export function stopped(message: string, problem: Problem, t: Translate): void {
  toast.error(message, { description: problemText(problem, t) })
}

// The change failed, and the words are the console's own and not the
// server's, such as "Thaw the zone first."
export function failedPhrase(message: string): void {
  toast.error(message)
}

// A fact that needs no action. The description is a second line, such as
// the words of the server, or a node such as a link. The toast gets a
// duration only where the caller gives one, and else keeps the 4 seconds of
// Sonner.
export function info(message: string, description?: ReactNode, duration?: number): void {
  const options = { ...(description ? { description } : {}), ...(duration === undefined ? {} : { duration }) }
  toast.info(message, Object.keys(options).length > 0 ? options : undefined)
}

// One toast that a rule of lib/ asks for, as keys and not words, so a test
// can hold it. A saved toast keeps its revision, so the page can give it an
// action, such as "Show in Audit". A done toast is a success that wrote no
// revision. An info toast and a warning can have a second line.
export type Notice =
  | { kind: "saved"; phrase: Phrase; revision: number }
  | { kind: "done"; phrase: Phrase }
  | { kind: "warning"; phrase: Phrase; description?: Phrase }
  | { kind: "info"; phrase: Phrase; description?: Phrase }
  | { kind: "failed"; problem: Problem }
  | { kind: "failedPhrase"; phrase: Phrase }

// Shows each notice, in order. action gives the button of a saved toast.
export function notify(
  notices: readonly Notice[],
  t: Translate,
  action?: (revision: number) => ToastAction | undefined,
): void {
  for (const notice of notices) {
    switch (notice.kind) {
      case "saved":
        saved(t(notice.phrase.key, notice.phrase.values), action?.(notice.revision))
        break
      case "done":
        saved(t(notice.phrase.key, notice.phrase.values))
        break
      case "warning":
        warned(
          t(notice.phrase.key, notice.phrase.values),
          notice.description ? t(notice.description.key, notice.description.values) : undefined,
        )
        break
      case "info":
        info(
          t(notice.phrase.key, notice.phrase.values),
          notice.description ? t(notice.description.key, notice.description.values) : undefined,
        )
        break
      case "failed":
        failed(notice.problem, t)
        break
      case "failedPhrase":
        failedPhrase(t(notice.phrase.key, notice.phrase.values))
        break
    }
  }
}
