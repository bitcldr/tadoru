// POST /api/zones/{id}/check: the checks of the PATCH of one zone.toml on the same body, with the
// If-Match and the key of that PATCH. It changes nothing and records nothing, so the key stays free
// for the save. Tests give their own fetch as the last parameter.
import { call, type Result } from "./client.ts"
import { checkZone } from "./gen/sdk.gen.ts"
import type { CheckedChange, Guard } from "./settings.ts"
import type { ZoneChange } from "./zones.ts"

export function checkZoneChange(
  id: string,
  body: ZoneChange,
  { ifMatch, idempotencyKey, signal }: Guard,
  send?: typeof fetch,
): Promise<Result<CheckedChange>> {
  const headers = { "if-match": ifMatch, "idempotency-key": idempotencyKey }
  return call(checkZone({ path: { id }, body, headers, signal, fetch: send }))
}
