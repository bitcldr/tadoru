// Tells which field of a form the server refused. A problem document names
// the refused field in setting. When that field is in the form, the form
// shows the problem under the field. Otherwise the answer is undefined, and
// the form shows the problem above its fields.
import type { Problem } from "../api/problem.ts"

export function problemField<Name extends string>(problem: Problem | null, fields: readonly Name[]): Name | undefined {
  const setting = problem?.setting
  return fields.find((field) => field === setting)
}
