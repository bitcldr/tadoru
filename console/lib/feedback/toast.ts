// The three toasts of the console, over Sonner. Every page uses these, so
// success and failure look the same everywhere.
import { toast } from "sonner"

import type { Problem } from "../api/problem.ts"
import { problemMessage, type Translate } from "./problem-message.ts"

// The change worked. The message uses the verb of the button, such as
// "Changes saved".
export function saved(message: string): void {
  toast.success(message)
}

// The change failed. The toast shows the words of the problem.
export function failed(problem: Problem, t: Translate): void {
  const { title, detail } = problemMessage(problem, t)
  toast.error(title, { description: detail })
}

// A fact that needs no action.
export function info(message: string): void {
  toast.info(message)
}
