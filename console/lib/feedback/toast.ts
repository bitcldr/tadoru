// The three toasts of the console, over Sonner. Every page uses these, so
// success and failure look the same everywhere.
import { toast } from "sonner"

import type { Problem } from "../api/problem.ts"
import { problemMessage, type Translate } from "./problem-message.ts"

// A button in a toast, such as "Show in History". The page gives onClick,
// because lib/ cannot use the router.
export type ToastAction = {
  label: string
  onClick: () => void
}

// The change worked. The message uses the verb of the button, such as
// "Changes saved". The action is optional.
export function saved(message: string, action?: ToastAction): void {
  if (action) toast.success(message, { action: { label: action.label, onClick: action.onClick } })
  else toast.success(message)
}

// The change failed. The toast shows the words of the problem.
export function failed(problem: Problem, t: Translate): void {
  const { title, detail } = problemMessage(problem, t)
  toast.error(title, { description: detail })
}

// A run of changes stopped at a failure. The message says what was done,
// such as "2 of 3 lists refreshed", and the words of the problem go under it.
export function stopped(message: string, problem: Problem, t: Translate): void {
  const { title, detail } = problemMessage(problem, t)
  toast.error(message, { description: detail ?? title })
}

// A fact that needs no action. The description is a second line, such as
// the words of the server.
export function info(message: string, description?: string): void {
  toast.info(message, description ? { description } : undefined)
}
