// The reads and the changes of the Shared keys page on the cache of queries. No answer of the list
// holds a secret. Tests give their own fetch as the last parameter.
import type { QueryFunctionContext } from "@tanstack/query-core"

import { unwrap } from "../../lib/api/client.ts"
import { keys } from "../../lib/api/keys.ts"
import { readTsigKeys } from "../../lib/api/tsig-keys.ts"

// The keys and the word of a key file that does not read. The page reads on open, after each
// change and on "Read again". It does not poll, because a key changes only by a write or by the
// command line.
export function tsigKeysQuery(send?: typeof fetch) {
  return {
    queryKey: keys.tsigKeys,
    queryFn: async ({ signal }: QueryFunctionContext) => unwrap(await readTsigKeys(signal, send)),
  }
}
