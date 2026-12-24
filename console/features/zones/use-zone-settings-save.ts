import { useMutation } from "@tanstack/react-query"
import { useNavigate } from "@tanstack/react-router"
import { useEffect, useRef, useState } from "react"
import { useTranslation } from "react-i18next"

import { useUnmountSignal } from "@/hooks/use-unmount-signal"
import type { Change } from "@/lib/api/keys"
import type { Applied } from "@/lib/api/settings"
import { changeZone, type ZoneChange } from "@/lib/api/zones"
import { historyHref } from "@/lib/drafts/form"
import { newKey } from "@/lib/drafts/key"
import { leavesUnknown, type SentOutcome, sendKeyed } from "@/lib/drafts/save"
import { sameValue } from "@/lib/drafts/values"
import { notify } from "@/lib/feedback/toast"
import type { LeaveStep, MemberStep } from "@/features/zones/catalog/catalog"
import type { ScopeStep } from "@/features/zones/catalog/scope"
import type { NsTtlStep } from "@/features/zones/ns-ttl"
import { runZoneChange, zoneChange } from "@/features/zones/reads"
import { noTagProblem } from "@/features/zones/remove"
import type { CheckStep } from "@/features/zones/secondary-check/check"
import { transfersPendingAfter, type TransfersStep } from "@/features/zones/transfers/transfers"
import type { UpdatesStep } from "@/features/zones/updates/updates-edit"

type Step = TransfersStep | NsTtlStep | CheckStep | ScopeStep | UpdatesStep | MemberStep | LeaveStep

type Options<S extends Step> = {
  id: string
  // The name of the zone without its final dot, for the toasts.
  name: string
  // The form or the question shows.
  open: boolean
  // What the drawer does with an outcome: transfersStep, nsTtlStep,
  // checkStep, scopeStep, updatesStep, memberStep or leaveStep.
  step: (outcome: SentOutcome<Applied>, name: string) => S
  // The zone that a save changes, where it is not the zone of the page: a
  // member, from the page of its catalog zone. The tag still comes from the
  // read of the page, because it names the revision.
  target?: string
  // What the outcome makes stale. A change of the zone `id` by default.
  change?: Change
}

// The zone of one save, where the caller picks it at the click: the target,
// its name for the toasts, and what the outcome makes stale. It wins over
// `target`, `name` and `change` of the options.
export type SaveAt = { target: string; name: string; change: Change }

// One change as it goes to the server. The dry run of the review and the save send the same one, and
// so does each repeated save. `unknown` says that a send of it can have landed.
export type ZoneRequest = { target: string; body: ZoneChange; key: string; tag: string; unknown: boolean }

// What a dry run needs of the save (useZoneCheck).
export type ZoneRequests = {
  // The request that the save of this body sends.
  requestOf: (body: ZoneChange, tag: string) => ZoneRequest
  // Another change came first, so the next save is a new request.
  drop: () => void
}

// The save of a drawer of the settings of zone.toml, or of a member of a
// catalog zone: one PATCH with a key, and in If-Match the tag of the read
// that the draft stands on (useDraftTag).
//
// The request stays while the zone and the body are the same and no answer
// settled it (transfersPendingAfter). A repeated save so goes with the key
// and the tag of its first try, also over a newer read. If the first try
// landed, the server gives its first answer. If it did not, a change that
// came after it gives a 409, and the save cannot write over that change. The
// outcome stays unknown until an answer settles the first try (leavesUnknown).
//
// A request lives for one opening of the form. The next opening makes a new
// one from the read that it shows.
//
// The mutation reads what `change` names after each outcome but `aborted`
// (readsAfter). A step that closes the drawer shows its toast here, and a
// zone that is gone takes the page back to the list where the step says so.
// A save can name its zone (SaveAt), so the zone that a review shows is the
// zone that the save changes.
export function useZoneSettingsSave<Body extends ZoneChange, S extends Step>({
  id,
  name,
  open,
  step,
  target = id,
  change = { kind: "zone", id },
}: Options<S>) {
  const { t } = useTranslation()
  const navigate = useNavigate()
  const alive = useUnmountSignal()
  const { mutateAsync, reset } = useMutation(zoneChange())
  const request = useRef<ZoneRequest | null>(null)
  const inFlight = useRef(false)
  const [saving, setSaving] = useState(false)

  function requestAt(at: string, body: ZoneChange, tag: string): ZoneRequest {
    const { current } = request
    const same = current !== null && current.target === at && sameValue(current.body, body)
    if (same && (current.unknown || current.tag === tag)) return current
    const next = { target: at, body, key: newKey(), tag, unknown: false }
    request.current = next
    return next
  }

  const requests: ZoneRequests = {
    requestOf: (body, tag) => requestAt(target, body, tag),
    drop: () => {
      request.current = null
    },
  }

  // Gives what the drawer does next, or null for a click while a save is in
  // flight. A read with no tag cannot save, and says so above the fields.
  async function save(body: Body, tag: string | undefined, at?: SaveAt): Promise<S | null> {
    const to = at ?? { target, name, change }
    if (inFlight.current) return null
    if (tag === undefined) return step({ kind: "failed", problem: noTagProblem() }, to.name)
    inFlight.current = true
    setSaving(true)
    try {
      const sent = requestAt(to.target, body, tag)
      const send = () =>
        sendKeyed((guard) => changeZone(sent.target, sent.body, guard), sent.tag, sent.key, { signal: alive() })
      const answer = await runZoneChange(mutateAsync, to.change, send, reset)
      const outcome: SentOutcome<Applied> =
        sent.unknown && answer.kind === "failed" && leavesUnknown(answer)
          ? { kind: "unknown", problem: answer.problem }
          : answer
      const unknown = sent.unknown || outcome.kind === "unknown" || outcome.kind === "aborted"
      request.current = transfersPendingAfter(outcome, sent) === null ? null : { ...sent, unknown }
      const next = step(outcome, to.name)
      const shown: Step = next
      if (shown.kind === "close") {
        notify([shown.notice], t, (revision) => ({
          label: t("settings.showInHistory"),
          onClick: () => void navigate(historyHref(revision)),
        }))
        if (shown.leave) void navigate({ to: "/zones/", ignoreBlocker: true })
      }
      return next
    } finally {
      inFlight.current = false
      setSaving(false)
    }
  }

  useEffect(() => {
    if (!open) request.current = null
  }, [open])

  return { saving, save, requests }
}
