// The read and the change of the blocking switch, as a query and a mutation of the cache
// (07-server-state.md, "What each rule of today becomes"). contexts/blocking.tsx watches them, and
// these rules decide each step. The query holds the Switch, so the end of a timed off is fixed at
// the time of its read. Each time is in epoch milliseconds of the browser. Tests give their own
// fetch as the last parameter.
import type { MutationFunctionContext, QueryFunctionContext } from "@tanstack/query-core"

import { type BlockingChange, type BlockingState, readBlockingState, setBlockingState } from "../api/blocking.ts"
import { type Result, unwrap } from "../api/client.ts"
import { keys, startChange } from "../api/keys.ts"
import { type Switch, switchOf } from "./switch.ts"

// The Switch after a read. `changed` is true when a change set the state while the read ran. Then
// the read drops its answer, because the answer can be older than the answer of the change
// (ADR-020.2), and the query keeps `held`, the Switch of the change. A failed read throws its
// Problem, so the query keeps its last Switch with the problem.
export function takeRead(
  result: Result<BlockingState>,
  held: Switch | undefined,
  now: number,
  changed = false,
): Switch {
  if (changed && held !== undefined) return held
  return switchOf(unwrap(result), now)
}

// The query of the switch. A change sets the state with setQueryData, and that counts as an update
// of the data. So a read that sees a new count of updates after its answer knows that a change
// landed while it ran. The read of this query itself counts only after its function returns.
export function switchQuery(send?: typeof fetch) {
  // send is the fetch of a test. It does not change what the read means, so it stays out of the key.
  // eslint-disable-next-line @tanstack/query/exhaustive-deps
  return {
    queryKey: keys.blockingState,
    queryFn: async ({ client, signal }: QueryFunctionContext): Promise<Switch> => {
      const updates = () => client.getQueryState(keys.blockingState)?.dataUpdateCount ?? 0
      const before = updates()
      const result = await readBlockingState(signal, send)
      const held = client.getQueryData<Switch>(keys.blockingState)
      return takeRead(result, held, Date.now(), updates() !== before)
    },
  }
}

// The change of the switch. It first stops the reads of the switch in flight, so none lands over
// its answer (ADR-046.12). It keeps the session of its start, so an answer after a log out changes
// nothing (startChange). A change that works sets the Switch of its answer, with no second read. A
// failed change keeps the state, because the state on the server did not change, and reads the
// switch again in place of the read that it stopped. The caller shows the Result in a toast, so the
// change never throws.
export function switchChange(send?: typeof fetch) {
  return {
    mutationFn: (change: BlockingChange) => setBlockingState(change, send),
    onMutate: async (_change: BlockingChange, { client }: MutationFunctionContext) => {
      const apply = startChange(client)
      await client.cancelQueries({ queryKey: keys.blockingState, exact: true })
      return apply
    },
    onSuccess: async (
      result: Result<BlockingState>,
      _change: BlockingChange,
      apply: ReturnType<typeof startChange> | undefined,
    ) => {
      if (!apply) return
      // The read runs on its own, so the toast of the change does not wait for it.
      if (!result.ok) return void apply({ kind: "blocking-switch-failed" })
      await apply({ kind: "blocking-switch", state: switchOf(result.data, Date.now()) })
    },
  }
}
