// The reads and the changes of the Shared keys page on the cache of queries. No answer of the list
// holds a secret. Tests give their own fetch as the last parameter.
import type { MutationFunctionContext } from "@tanstack/query-core"

import type { Result } from "../../lib/api/client.ts"
import { startChange } from "../../lib/api/keys.ts"
import { consoleProblem, NETWORK_PROBLEM_TYPE, type Problem } from "../../lib/api/problem.ts"
import { secretChange } from "../../lib/api/secret-change.ts"
import {
  type AddedTsigKey,
  addTsigKey,
  type NewTsigKey,
  removeTsigKey,
  type TsigKeys,
} from "../../lib/api/tsig-keys.ts"
import { startWork } from "../../lib/session/work.ts"
import { type AddContext, type AddStep, addStep, type RemoveStep, removeStep } from "./view.ts"

// The one read of the view of a lost answer, as a Result: the read of the page, so the table behind
// the drawer shows it too. The query throws the Problem of a failed read, and a stop of the read
// is a read with no answer.
export async function readForLost(read: () => Promise<TsigKeys>): Promise<Result<TsigKeys>> {
  try {
    return { ok: true, data: await read(), etag: undefined }
  } catch (error) {
    const known = typeof error === "object" && error !== null && typeof (error as Problem).type === "string"
    return { ok: false, problem: known ? (error as Problem) : consoleProblem(NETWORK_PROBLEM_TYPE, String(error)) }
  }
}

// How long a change waits after the first 429 busy, before it sends once more. The server answers
// that 429 before the change starts, so the second send is no repeat of a change.
const BUSY_WAIT_MS = 1000

// The end of a change whose second send does not go out, because the person who started it left.
const LEFT: Result<never> = {
  ok: false,
  problem: consoleProblem(NETWORK_PROBLEM_TYPE, "the session changed before the second send"),
}

export type Wait = (ms: number) => Promise<void>
const sleep: Wait = (ms) => new Promise((done) => setTimeout(done, ms))

// One send of the form and its step, with one more send after the first 429 busy.
export async function addRun(
  add: () => Promise<Result<AddedTsigKey>>,
  context: Omit<AddContext, "tries">,
  wait: Wait = sleep,
): Promise<AddStep> {
  const work = startWork()
  for (let tries = 0; ; tries += 1) {
    const answer = tries === 0 || work.isHere() ? await add() : LEFT
    const step = addStep(answer, { ...context, tries })
    if (step.kind !== "wait") return step
    await wait(BUSY_WAIT_MS)
  }
}

// A DELETE and its step, with one more DELETE after the first 429 busy.
export async function removeRun(remove: () => Promise<Result<unknown>>, wait: Wait = sleep): Promise<RemoveStep> {
  const work = startWork()
  for (let tries = 0; ; tries += 1) {
    const step = removeStep(tries === 0 || work.isHere() ? await remove() : LEFT, tries)
    if (step.kind !== "wait") return step
    await wait(BUSY_WAIT_MS)
  }
}

type Apply = ReturnType<typeof startChange>

export type AddVariables = { body: NewTsigKey; context: Omit<AddContext, "tries"> }

// The add of a key. The variables hold a given secret, and the answer can hold a made one, so the
// change leaves the cache as it settles (secretChange), and the form sends it through runSecret,
// which resets its observer. It keeps the session of its start, and reads the list and the health
// again where its step says so.
export function tsigKeyAdd(send?: typeof fetch, wait?: Wait) {
  return secretChange({
    mutationFn: ({ body, context }: AddVariables) => addRun(() => addTsigKey(body, send), context, wait),
    onMutate: (_variables: AddVariables, { client }: MutationFunctionContext): Apply => startChange(client),
    onSuccess: (step: AddStep, _variables: AddVariables, apply: Apply | undefined) => {
      if (apply && step.reads) void apply({ kind: "tsig-keys" })
    },
  })
}

// The secret that the server made, out of the mutation: the drawer keeps it in its own state alone.
// The cache dropped the mutation as it settled, and the reset drops the answer from the observer.
export function takeTsigSecret(step: { added: AddedTsigKey }, reset: () => void): string {
  reset()
  return step.added.secret_base64 ?? ""
}

// The remove of a key by its name. Its answer holds no secret.
export function tsigKeyRemove(send?: typeof fetch, wait?: Wait) {
  return {
    mutationFn: (name: string) => removeRun(() => removeTsigKey(name, send), wait),
    onMutate: (_name: string, { client }: MutationFunctionContext): Apply => startChange(client),
    onSuccess: (step: RemoveStep, _name: string, apply: Apply | undefined) => {
      if (apply && step.reads) void apply({ kind: "tsig-keys" })
    },
  }
}
