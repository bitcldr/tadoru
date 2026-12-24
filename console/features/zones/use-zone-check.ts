import { useQueryClient } from "@tanstack/react-query"
import { useEffect, useEffectEvent, useState } from "react"
import { useTranslation } from "react-i18next"

import type { Result } from "@/lib/api/client"
import { startChange } from "@/lib/api/keys"
import type { CheckedChange } from "@/lib/api/settings"
import { checkZoneChange } from "@/lib/api/zone-check"
import type { ZoneChange } from "@/lib/api/zones"
import { type Check, checkAnswer, type CheckedState, checkSignal } from "@/lib/drafts/check"
import { zoneCheckWarnings } from "@/features/zones/add"
import { isZoneFrozen } from "@/features/zones/transfers/transfers"
import type { ZoneRequest, ZoneRequests } from "@/features/zones/use-zone-settings-save"

type Options<Body extends ZoneChange> = {
  id: string
  // The review shows, and no save runs. Else no check runs, and the answer goes.
  active: boolean
  // The body that "Save changes" sends, and the tag of the draft (useDraftTag).
  body: Body
  tag: string | undefined
  // The request that the save of this body sends (useZoneSettingsSave). The check sends the same.
  requests: ZoneRequests
  // The primaries of the zone after the save, for the words of its warnings.
  primaries: readonly string[]
  // Another change came first. The hook reads the zone again, and the drawer does what it does for
  // the same answer to a save. `revision` is the one that the server names.
  onMoved: (revision: number | null) => void
  // The drawer stays open over a frozen zone, so the hook reads the zone again where the check says
  // that it is frozen.
  readsFrozen?: boolean
}

// The dry run of the review of a drawer of zone.toml: it asks as the review opens, and again where
// the body or the tag changes under it. The answer stays with the request that it checked, and shows
// only while the save sends that one. An answer for an older request does nothing. The answer never
// locks the save.
export function useZoneCheck<Body extends ZoneChange>(options: Options<Body>): Check | null {
  const { id, active, body, tag, requests, primaries, onMoved, readsFrozen = false } = options
  const { t } = useTranslation()
  const client = useQueryClient()
  const [answer, setAnswer] = useState<{ request: ZoneRequest; check: CheckedState | null } | null>(null)

  // The body as text, so a render with an equal body asks nothing.
  const sent = JSON.stringify(body)
  const asks = active && tag !== undefined && sent !== "{}"

  const ask = useEffectEvent(async (tagOf: string, signal: AbortSignal) => {
    const request = requests.requestOf(body, tagOf)
    const { body: sent, tag: ifMatch, key } = request
    const guard = { ifMatch, idempotencyKey: key, signal: checkSignal([signal]) }
    return { request, result: await checkZoneChange(id, sent, guard) }
  })
  // Whether the answer is for the request of the review that shows now. The end of the effect stops an
  // older request too, but only after the render that made it old.
  const isCurrent = useEffectEvent(
    (request: ZoneRequest) => asks && tag !== undefined && requests.isPresent(request, body, tag),
  )
  // The state after an answer, or null for the 409 of another change, which the save meets too.
  const read = useEffectEvent((result: Result<CheckedChange>): { check: CheckedState | null } | null => {
    const check = checkAnswer(result, {
      field: ({ setting }) => setting ?? null,
      warnings: (warnings) => zoneCheckWarnings(id, warnings, primaries, t),
    })
    if (readsFrozen && check?.kind === "refused" && isZoneFrozen(check.problem)) {
      void startChange(client)({ kind: "zone", id })
    }
    if (check?.kind !== "stale") return { check }
    requests.drop()
    void startChange(client)({ kind: "zone", id })
    onMoved(check.problem.current_revision ?? null)
    return null
  })

  useEffect(() => {
    if (!asks || tag === undefined) return
    const controller = new AbortController()
    void ask(tag, controller.signal).then(({ request, result }) => {
      if (controller.signal.aborted || !isCurrent(request)) return
      const state = read(result)
      setAnswer(state === null ? null : { request, ...state })
    })
    return () => {
      controller.abort()
      setAnswer(null)
    }
  }, [asks, id, tag, sent])

  if (!asks) return null
  const present = answer !== null && requests.isPresent(answer.request, body, tag)
  return present ? answer.check : { kind: "checking" }
}
