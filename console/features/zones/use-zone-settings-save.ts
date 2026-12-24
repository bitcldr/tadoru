import { useMutation } from "@tanstack/react-query"
import { useNavigate } from "@tanstack/react-router"
import { useCallback, useEffect, useRef, useState } from "react"
import { useTranslation } from "react-i18next"

import { useUnmountSignal } from "@/hooks/use-unmount-signal"
import type { Change } from "@/lib/api/keys"
import type { Applied } from "@/lib/api/settings"
import { changeZone, type ZoneChange } from "@/lib/api/zones"
import { historyHref } from "@/lib/drafts/form"
import { keyFor } from "@/lib/drafts/key"
import { type SentOutcome, sendKeyed } from "@/lib/drafts/save"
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
  // The tag of the read of the zone, for If-Match.
  tag: string | undefined
  // The form or the question shows.
  open: boolean
  // What the drawer does with an outcome: transfersStep, nsTtlStep,
  // checkStep, scopeStep, updatesStep, memberStep or leaveStep.
  step: (outcome: SentOutcome<Applied>, name: string) => S
  // The zone that a save changes, where it is not the zone of the page: a
  // member, from the page of its catalog zone. The tag of the read of the
  // page still goes in If-Match, because it names the revision.
  target?: string
  // What the outcome makes stale. A change of the zone `id` by default.
  change?: Change
}

// The zone of one save, where the caller picks it at the click: the target,
// its name for the toasts, and what the outcome makes stale. It wins over
// `target`, `name` and `change` of the options.
export type SaveAt = { target: string; name: string; change: Change }

// A save whose outcome is not known, with the key and the tag of its first try. `opening` counts the
// openings of the form, so a later opening knows a save of an earlier one.
type Kept<Body> = { key: string; tag: string; opening: number; body: { target: string; body: Body } }

// The save of a drawer of the settings of zone.toml, or of a member of a
// catalog zone: one PATCH with the tag of the read of the page in If-Match,
// and a key that stays while the zone and the body are the same and the
// server kept nothing under it (transfersPendingAfter). The panel owns the
// hook, so the key outlives a close of the drawer.
//
// A repeated save goes with the key and the tag of its first try. A first try
// that did not land then meets each change that came after it as a 409. With
// the tag of a later read it would write over that change. A form that opens
// again over a later read shows what is there now, so its save is a new one:
// the kept save goes, with its key.
//
// The mutation reads what `change` names after each
// outcome but `aborted` (readsAfter). A step that closes the drawer shows its
// toast here, and a zone that is gone takes the page back to the list where
// the step says so. `pinned` is the zone and the body of a save whose key
// stays, so the drawer of a member opens again on that zone and those groups.
// A save can name its zone (SaveAt), so the zone that a review shows is the
// zone that the save changes. `forget` drops the kept key. A question whose body
// is always the same calls it once it is closed and a read shows that its change
// landed (useForgetLanded). Else the same change of a later day would send the old
// key, and the server would answer with the first outcome and change nothing.
// `checkKey` gives the dry run of a body the key that the save of that body then
// sends, because the server answers a check as it answers the save of its key. The
// outcome of a save drops it.
export function useZoneSettingsSave<Body extends ZoneChange, S extends Step>({
  id,
  name,
  tag,
  open,
  step,
  target = id,
  change = { kind: "zone", id },
}: Options<S>) {
  const { t } = useTranslation()
  const navigate = useNavigate()
  const alive = useUnmountSignal()
  const { mutateAsync, reset } = useMutation(zoneChange())
  const pending = useRef<Kept<Body> | null>(null)
  const checked = useRef<{ key: string; body: { target: string; body: ZoneChange } } | null>(null)
  const opening = useRef(0)
  const inFlight = useRef(false)
  const [saving, setSaving] = useState(false)
  const [pinned, setPinned] = useState<{ target: string; body: Body } | null>(null)

  // The kept save of the same zone and body.
  function keptOf(pair: { target: string; body: ZoneChange }): Kept<Body> | null {
    const { current } = pending
    return current !== null && sameValue(current.body, pair) ? current : null
  }

  function checkKey(body: ZoneChange): string {
    const pair = { target, body }
    const key = keptOf(pair)?.key ?? keyFor(checked.current, pair)
    checked.current = { key, body: pair }
    return key
  }

  // Gives what the drawer does next, or null for a click while a save is in
  // flight. A read with no tag cannot save, and says so above the fields.
  async function save(body: Body, at?: SaveAt): Promise<S | null> {
    const to = at ?? { target, name, change }
    if (inFlight.current) return null
    if (tag === undefined) return step({ kind: "failed", problem: noTagProblem() }, to.name)
    inFlight.current = true
    setSaving(true)
    try {
      const pair = { target: to.target, body }
      const { key, tag: first } = keptOf(pair) ?? { key: keyFor(checked.current, pair), tag }
      const sent = { key, tag: first, opening: opening.current, body: pair }
      pending.current = sent
      checked.current = null
      const send = () => sendKeyed((guard) => changeZone(to.target, body, guard), first, key, { signal: alive() })
      const outcome = await runZoneChange(mutateAsync, to.change, send, reset)
      pending.current = transfersPendingAfter(outcome, sent) === null ? null : sent
      setPinned(pending.current?.body ?? null)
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

  const forget = useCallback(() => {
    pending.current = null
    checked.current = null
    setPinned(null)
  }, [])

  useEffect(() => {
    if (!open) return
    return () => {
      opening.current += 1
    }
  }, [open])
  useEffect(() => {
    const { current } = pending
    if (current !== null && current.opening !== opening.current && current.tag !== tag) forget()
  }, [open, tag, forget])

  return { saving, save, pinned, forget, checkKey }
}

// Drops the kept key of a question that is closed, once a read shows that its
// change landed. While the question is open, the key stays, because the next send
// needs it to get the first answer.
export function useForgetLanded(forget: () => void, open: boolean, landed: boolean) {
  const over = !open && landed
  useEffect(() => {
    if (over) forget()
  }, [over, forget])
}
