// The settings of the login at a provider, a service outside this server that says who a person is. The read
// takes an administrator. No answer holds the client secret, only whether it is set and fits.
import type { QueryFunctionContext } from "@tanstack/query-core"

import { call, type Result, unwrap } from "./client.ts"
import { readSignInSettings as getSignInSettings } from "./gen/sdk.gen.ts"
import type * as Gen from "./gen/types.gen.ts"
import { keys } from "./keys.ts"
import { BAD_BODY_PROBLEM_TYPE, consoleProblem } from "./problem.ts"

export type SignInSettings = Gen.SignInSettings
export type ClientSecretState = Gen.ClientSecretState

export async function readSignInSettings(signal?: AbortSignal, send?: typeof fetch): Promise<Result<SignInSettings>> {
  const result = await call(getSignInSettings({ signal, fetch: send }))
  if (!result.ok || isSettings(result.data)) return result
  const detail =
    "the settings of the sign-in need an object settings with an object oidc, a callback and a client_secret"
  return { ok: false, problem: consoleProblem(BAD_BODY_PROBLEM_TYPE, detail) }
}

// The page reads on open and on "Read again". A 403 says that the account is no administrator now, so it takes
// the older settings out of the cache. Another failure keeps them.
export function signInSettingsQuery(send?: typeof fetch) {
  return {
    queryKey: keys.signInSettings,
    queryFn: async ({ signal, client }: QueryFunctionContext) => {
      const result = await readSignInSettings(signal, send)
      if (!result.ok && result.problem.status === 403) {
        const query = client.getQueryCache().find({ queryKey: keys.signInSettings, exact: true })
        query?.setState({ data: undefined, dataUpdatedAt: 0 })
      }
      return unwrap(result)
    },
  }
}

function isSettings(answer: unknown): boolean {
  if (!isObject(answer) || !isObject(answer.settings) || !isObject(answer.settings.oidc)) return false
  const { callback, client_secret: secret } = answer
  return (callback === null || typeof callback === "string") && typeof secret === "string"
}

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value)
}
