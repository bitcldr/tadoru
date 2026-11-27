import { useMutation, useQueryClient } from "@tanstack/react-query"
import { useNavigate } from "@tanstack/react-router"
import { useRef, useState } from "react"
import { useTranslation } from "react-i18next"

import { useUnmountSignal } from "@/hooks/use-unmount-signal"
import { keys as cacheKeys, startChange } from "@/lib/api/keys"
import { checkConvert, type Converted, type ConvertZone } from "@/lib/api/zones"
import { checkSignal } from "@/lib/drafts/check"
import { historyHref } from "@/lib/drafts/form"
import { failedPhrase, info, saved } from "@/lib/feedback/toast"
import { convertChange } from "@/features/zones/reads"
import {
  type ConvertCheck,
  convertCheck,
  convertKey,
  type ConvertKeys,
  convertKeysAfter,
  convertKeysChecked,
  convertKeysStale,
  type ConvertStep,
  convertStep,
  NO_KEYS,
  pendingMove,
  savedPhrase,
  targetOfBody,
} from "@/features/zones/convert/convert"

type Options = {
  id: string
  // The name of the zone without its final dot, for the toasts.
  name: string
  // A convert that landed, whatever the panel shows: the page drops its lines.
  onLanded: () => void
}

// What a check gives the panel: the answer of the server, or "landed" where
// the key names a convert that landed, which the hook has shown as a convert
// that worked. `sent` is the tag that the check sent in If-Match, which can be
// the first tag of the pending send and not the tag that the panel gave.
export type CheckAnswer = (Exclude<ConvertCheck, { kind: "checking" }> | { kind: "landed" }) & { sent: string }

// "Change kind" of the page of one zone. The page keeps the keys, not the
// panel, so a close of the panel keeps the key of a convert whose outcome is
// not known. `busy` is true from the click to the outcome. The hook shows the
// toast of each step that closes the panel, and opens the page of the new id
// after a convert that moved the zone. A check whose key names a convert that
// landed is that convert, so it closes the panel the same way: so "Read
// again" after an outcome that is not known, and a page whose old id is gone,
// both find the convert.
export function useConvert({ id, name, onLanded }: Options) {
  const { t } = useTranslation()
  const navigate = useNavigate()
  const client = useQueryClient()
  const alive = useUnmountSignal()
  const { mutateAsync, reset } = useMutation(convertChange(id))
  const keys = useRef<ConvertKeys>(NO_KEYS)
  // The id that a pending convert moves the zone to. The page reads it, so it
  // lives in the state too.
  const [moveTo, setMoveTo] = useState<string | null>(null)
  const [open, setOpen] = useState(false)
  const [sending, setSending] = useState(false)
  const inFlight = useRef(false)

  function setKeys(next: ConvertKeys) {
    keys.current = next
    setMoveTo(pendingMove(next))
  }

  // The convert landed: the toast with "Show in History", the move to the
  // page of the new id, and the reads of that id.
  function landed(answer: Converted, body: ConvertZone) {
    setKeys(NO_KEYS)
    setOpen(false)
    onLanded()
    const lines = [
      answer.zone === id ? null : t("zones.convert.savedMoved", { id: answer.zone }),
      answer.dropped.length === 0 ? null : t("zones.convert.savedDropped", { keys: answer.dropped.join(", ") }),
    ].filter((line) => line !== null)
    const phrase = savedPhrase(targetOfBody(body), name, answer.revision)
    saved(
      t(phrase.key, phrase.values),
      { label: t("settings.showInHistory"), onClick: () => void navigate(historyHref(answer.revision)) },
      lines.length > 0 ? lines.join(" ") : undefined,
    )
    if (answer.zone !== id) {
      void navigate({ to: "/zones/$id/", params: { id: answer.zone }, replace: true, ignoreBlocker: true })
    }
  }

  function gone() {
    setKeys(NO_KEYS)
    setOpen(false)
    info(t("zones.gone", { name }))
    void client.invalidateQueries({ queryKey: cacheKeys.zones, exact: true })
    void navigate({ to: "/zones/", ignoreBlocker: true })
  }

  // The dry run of the body, with the key and the tag that its save sends.
  // `signal` stops it when the panel drops it.
  async function check(body: ConvertZone, tag: string, signal: AbortSignal): Promise<CheckAnswer | null> {
    const sent = convertKey(keys.current, body, tag)
    keys.current = convertKeysChecked(keys.current, sent)
    const result = await checkConvert(id, body, {
      ifMatch: sent.tag,
      idempotencyKey: sent.key,
      signal: checkSignal([alive(), signal]),
    })
    if (signal.aborted || alive().aborted) return null
    const answer = convertCheck(result, targetOfBody(body))
    if (answer.kind === "accepted" && answer.already !== null && answer.command !== null) {
      const { zone, carried, dropped, already: revision, command } = answer
      const landedAnswer = { zone, carried, dropped, revision, command }
      void startChange(client)({ kind: "zone-file", id: zone })
      landed(landedAnswer, body)
      return { kind: "landed", sent: sent.tag }
    }
    if (answer.kind === "gone") {
      gone()
      return null
    }
    // Another change came first. The server reads a known key from its ledger
    // first, so a pending send of this body did not land, and the zone is
    // still at its id, also while a move waits. The zone reads again, and the
    // panel checks again on the tag of the new read.
    if (answer.kind === "stale") {
      setKeys(convertKeysStale(keys.current, body))
      void startChange(client)({ kind: "zone", id })
    }
    return { ...answer, sent: sent.tag }
  }

  // The check of the pending convert, after an outcome that is not known: it
  // says whether the convert landed. Where it did not land and the zone kept
  // its id, the zone reads again. `tag` is the tag of the latest read, which
  // the check sends where the pending send keeps none of its own.
  async function resolve(tag: string | undefined): Promise<CheckAnswer | null> {
    const pending = keys.current.pending
    const at = pending?.tag ?? tag
    if (pending === null || at === undefined) return null
    const answer = await check(pending.body, at, new AbortController().signal)
    if (answer !== null && answer.kind !== "landed" && pending.body.id == null) {
      void startChange(client)({ kind: "zone", id })
    }
    return answer
  }

  // Sends the convert, and gives the step that the panel shows, or null where
  // a convert is in flight already.
  async function save(body: ConvertZone, tag: string): Promise<ConvertStep | null> {
    if (inFlight.current) return null
    inFlight.current = true
    setSending(true)
    try {
      const sent = convertKey(keys.current, body, tag)
      // The key is set before the send, so a second click finds it.
      setKeys({ ...keys.current, pending: sent })
      const outcome = await mutateAsync({ body, tag: sent.tag, key: sent.key, move: body.id ?? null, signal: alive() })
      reset()
      setKeys(convertKeysAfter(keys.current, sent, outcome))
      const step = convertStep(outcome, targetOfBody(body))
      switch (step.kind) {
        case "saved":
          landed(step.answer, body)
          break
        case "frozen":
          setOpen(false)
          failedPhrase(t("zones.thawFirst"))
          break
        case "gone":
          gone()
          break
        default:
          break
      }
      return step
    } finally {
      inFlight.current = false
      setSending(false)
    }
  }

  return { open, setOpen, sending, moveTo, check, resolve, save }
}

export type Convert = ReturnType<typeof useConvert>
