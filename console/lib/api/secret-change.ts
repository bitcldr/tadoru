// A change whose variables hold a password, or whose answer holds the secret of a token. No React
// here: a test runs it in Node.
import type { MutationFunctionContext } from "@tanstack/query-core"

// The options of such a change. It never waits in the cache: it leaves it as it settles, by the
// identity of its variables, so no timer keeps the secret (gcTime 0 is the fallback). Its variables
// are an object of their own, so no other change has the same ones.
// A string or a number can be the same value in two changes, so the type refuses it.
type Secret = { mutationFn: (variables: never) => Promise<unknown> }
type ObjectVariables<Options extends Secret> = Parameters<Options["mutationFn"]>[0] extends object ? unknown : never

export function secretChange<Options extends Secret>(options: Options & ObjectVariables<Options>) {
  return {
    ...options,
    gcTime: 0,
    onSettled: (
      _answer: unknown,
      _error: unknown,
      variables: unknown,
      _apply: unknown,
      { client }: MutationFunctionContext,
    ) => {
      const cache = client.getMutationCache()
      for (const mutation of cache.findAll({ predicate: (found) => found.state.variables === variables })) {
        cache.remove(mutation)
      }
    },
  }
}

// Sends a secret change from a page, and resets its observer after the answer. A refused login keeps
// the page open, and its observer would hold the password in its variables until the next submit.
export async function runSecret<V extends object, R>(
  mutate: (variables: V) => Promise<R>,
  reset: () => void,
  variables: V,
): Promise<R> {
  try {
    return await mutate(variables)
  } finally {
    reset()
  }
}
