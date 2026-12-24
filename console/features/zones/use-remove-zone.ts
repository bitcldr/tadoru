import { useMutation, useQueryClient } from "@tanstack/react-query"
import { useNavigate } from "@tanstack/react-router"
import { useRef, useState } from "react"
import { useTranslation } from "react-i18next"

import { useUnmountSignal } from "@/hooks/use-unmount-signal"
import { keys } from "@/lib/api/keys"
import { removeZone, type ZoneRow, type ZonesRead } from "@/lib/api/zones"
import { failed, notify, saved, warned } from "@/lib/feedback/toast"
import { type Phrase, textOf } from "@/lib/phrase"
import { historyHref } from "@/lib/drafts/form"
import { sendKeyed } from "@/lib/drafts/save"
import { keepPending, sentFor, startPending, type ZonePending } from "@/features/zones/add"
import { zoneNames } from "@/features/zones/catalog/catalog"
import { zoneOutcome } from "@/features/zones/outcome"
import { askRemoval, changeOf, runZoneChange, zoneChange } from "@/features/zones/reads"

// The zone that the question asks about, with the tag of its read, and its
// kind, the count of its members and whether a catalog zone lists it, for the words of the question.
export type AskedZone = {
  id: string
  name: string
  tag: string
  kind: ZoneRow["kind"]
  members: number
  listed: boolean
}

// The time that a toast with warnings stays: its sentences need longer than the 4 seconds of Sonner.
const WARNINGS_MS = 10_000

// The toast of a change that landed, with the link to its revision. The
// mutation of the change reads what it changed. `warnings` are what the server
// warns of in the zone: the toast is then a warning, with them on its second line.
export function useSavedToast() {
  const { t } = useTranslation()
  const navigate = useNavigate()
  return (
    key: string,
    name: string,
    revision: number,
    values: Record<string, unknown> = {},
    warnings: readonly Phrase[] = [],
  ) => {
    const text = t(key, { name, ...values })
    const action = { label: t("settings.showInHistory"), onClick: () => void navigate(historyHref(revision)) }
    if (warnings.length === 0) return saved(text, action)
    warned(text, warnings.map((warning) => textOf(warning, t)).join(" "), action, WARNINGS_MS)
  }
}

// "Remove zone" from the list: read the zone for its tag, ask, then send the
// removal. `pendingRef` keeps the key of a removal with no known outcome. The
// removal reads the list again after its outcome (zoneChange). `readAgain`
// reads it where the zone was gone before the question.
export function useRemoveZone(pendingRef: React.RefObject<ZonePending>, readAgain: () => void) {
  const { t } = useTranslation()
  const alive = useUnmountSignal()
  const savedToast = useSavedToast()
  const client = useQueryClient()
  const { mutateAsync, reset } = useMutation(zoneChange())
  const [asked, setAsked] = useState<AskedZone | null>(null)
  const [open, setOpen] = useState(false)
  // A second click while the zone reads does nothing.
  const reading = useRef(false)

  async function start(id: string, name: string, kind: ZoneRow["kind"]) {
    if (reading.current) return
    reading.current = true
    const after = await askRemoval(client, id, name, alive())
    reading.current = false
    // A page that closed shows nothing, also not a network failure.
    if (after === null) return
    if (after.kind === "ask") {
      setAsked({ id, name, tag: after.tag, kind, members: after.members, listed: after.listed })
      setOpen(true)
      return
    }
    notify([after.notice], t)
    if (after.reload) readAgain()
  }

  async function confirm() {
    if (asked === null) return
    const { id, name, tag } = asked
    const sent = sentFor(pendingRef.current, "remove", id, tag)
    pendingRef.current = startPending(pendingRef.current, "remove", id, sent)
    const send = () => sendKeyed((guard) => removeZone(id, guard), tag, sent.key, { signal: alive() })
    const outcome = await runZoneChange(mutateAsync, changeOf("remove", id, "list"), send, reset)
    pendingRef.current = keepPending(pendingRef.current, "remove", id, sent, outcome)
    if (outcome.kind === "saved") {
      savedToast("zones.removed", name, outcome.answer.revision)
      return
    }
    // The toast of a catalog zone that zones name names them by the rows of the list.
    const result = zoneOutcome("remove", outcome, name, zoneNames(client.getQueryData<ZonesRead>(keys.zones)?.data))
    switch (result.kind) {
      case "toast":
      case "gone":
        notify([result.notice], t)
        break
      case "reload":
        break
      case "unknown":
      case "field":
      case "form":
        failed(result.problem, t)
        break
      case "saved":
      case "aborted":
        break
    }
  }

  return {
    asked,
    open,
    setOpen,
    start: (id: string, name: string, kind: ZoneRow["kind"]) => void start(id, name, kind),
    confirm: () => void confirm(),
  }
}
