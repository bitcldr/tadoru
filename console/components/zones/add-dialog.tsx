"use client"

import { type FormEvent, useEffect, useId, useRef, useState } from "react"
import { useTranslation } from "react-i18next"

import { TextField } from "@/components/accounts/form"
import { ProblemLines } from "@/components/feedback/states"
import { Button } from "@/components/ui/button"
import { Dialog, DialogContent, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog"
import { Field, FieldDescription, FieldLabel } from "@/components/ui/field"
import { Textarea } from "@/components/ui/textarea"
import { KindBar } from "@/components/zones/kind-bar"
import { addressesIdOf } from "@/components/zones/stub-servers"
import { StubSource } from "@/components/zones/stub-source"
import type { Problem } from "@/lib/api/problem"
import { addZone } from "@/lib/api/zones"
import { sendKeyed } from "@/lib/settings/save"
import {
  type AddDraft,
  addBody,
  EMPTY_ADD,
  keepPending,
  missingAddress,
  sentFor,
  startPending,
  withId,
  withName,
  type ZonePending,
} from "@/lib/zones/add"
import { zoneOutcome } from "@/lib/zones/outcome"
import { needsAddresses } from "@/lib/zones/view"

const PROBLEM_ID = "add-zone-problem"
const SERVER_ID = "add-zone-server"

type AddZoneProps = {
  open: boolean
  onOpenChange: (open: boolean) => void
  // The pending change of the page, so a resend after "unknown" keeps its key.
  pendingRef: React.RefObject<ZonePending>
  // Shows the toast of an added zone and reads the list again.
  onAdded: (name: string, revision: number) => void
  signal: () => AbortSignal
}

// "Add zone": the kind, the name, the id and, for a primary, the name server
// and, where the server needs them, its addresses. A stub takes its
// primaries or the servers that the user lists. The form lives inside the dialog, so closing it drops what the
// user typed. An unknown outcome keeps the dialog and the key.
export function AddZoneDialog({ open, onOpenChange, ...rest }: AddZoneProps) {
  const { t } = useTranslation()
  const [busy, setBusy] = useState(false)
  return (
    <Dialog open={open} onOpenChange={(next) => (busy ? undefined : onOpenChange(next))}>
      <DialogContent
        showCloseButton={false}
        className="max-h-[calc(100dvh-2rem)] grid-rows-[auto_minmax(0,1fr)] sm:max-w-lg"
      >
        <DialogHeader>
          <DialogTitle>{t("zones.addTitle")}</DialogTitle>
        </DialogHeader>
        <AddZoneForm busy={busy} setBusy={setBusy} onClose={() => onOpenChange(false)} {...rest} />
      </DialogContent>
    </Dialog>
  )
}

type FormProps = Omit<AddZoneProps, "open" | "onOpenChange"> & {
  busy: boolean
  setBusy: (busy: boolean) => void
  onClose: () => void
}

function AddZoneForm({ busy, setBusy, onClose, pendingRef, onAdded, signal }: FormProps) {
  const { t } = useTranslation()
  const [draft, setDraftState] = useState(EMPTY_ADD)
  const [problem, setProblem] = useState<Problem | null>(null)
  // The words of the server under Id.
  const [idError, setIdError] = useState<string | null>(null)
  const [unknown, setUnknown] = useState(false)
  // The row of the servers that has no address, until the user edits the form.
  const [missing, setMissing] = useState<number | null>(null)
  // Every edit of the form goes through here, and clears the refusal.
  function setDraft(next: AddDraft) {
    setMissing(null)
    setDraftState(next)
  }
  const addressesId = useId()
  const idRef = useRef<HTMLInputElement>(null)
  const [refused, setRefused] = useState(0)

  // A refusal moves the focus: to Id for its own words, else to the lines
  // above the fields.
  useEffect(() => {
    if (refused === 0) return
    const target = idError === null ? document.getElementById(PROBLEM_ID) : idRef.current
    target?.focus()
  }, [refused, idError])

  async function onSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (draft.kind === "stub" && draft.source === "listed") {
      const row = missingAddress(draft.servers, draft.name)
      if (row !== null) {
        setMissing(row)
        document.getElementById(addressesIdOf(SERVER_ID, row))?.focus()
        return
      }
    }
    const body = addBody(draft)
    const sent = sentFor(pendingRef.current, "add", "", body)
    pendingRef.current = startPending(pendingRef.current, "add", "", sent)
    setBusy(true)
    setProblem(null)
    setIdError(null)
    setUnknown(false)
    const outcome = await sendKeyed((guard) => addZone(body, guard), undefined, sent.key, { signal: signal() })
    pendingRef.current = keepPending(pendingRef.current, "add", "", sent, outcome)
    setBusy(false)
    if (outcome.kind === "saved") {
      onClose()
      onAdded(body.name, outcome.answer.revision)
      return
    }
    const result = zoneOutcome("add", outcome, body.name)
    switch (result.kind) {
      case "field":
        setIdError(result.problem.detail ?? result.problem.title)
        break
      case "form":
        setProblem(result.problem)
        break
      case "unknown":
        setProblem(result.problem)
        setUnknown(true)
        break
      default:
        // An add gives no other result: a failure shows as a form, and the
        // page aborts only on unmount.
        return
    }
    setRefused((count) => count + 1)
  }

  return (
    <form onSubmit={(event) => void onSubmit(event)} className="flex min-h-0 flex-col gap-4">
      <div className="-mx-1 flex min-h-0 flex-col gap-4 overflow-y-auto px-1 py-1">
        <ProblemLines problem={problem} id={PROBLEM_ID} />
        {unknown ? (
          <p role="alert" className="text-crimson text-sm font-medium">
            {t("zones.addUnknown")}
          </p>
        ) : null}
        <fieldset disabled={busy} className="flex flex-col gap-4">
          <KindBar value={draft.kind} onChange={(kind) => setDraft({ ...draft, kind })} />
          <TextField
            label="zones.name"
            value={draft.name}
            onChange={(name) => setDraft(withName(draft, name))}
            autoComplete="off"
            required
          />
          <TextField
            label="zones.id"
            help="zones.idHelp"
            value={draft.id}
            onChange={(id) => setDraft(withId(draft, id))}
            autoComplete="off"
            required
            error={idError}
            inputRef={idRef}
          />
          {draft.kind === "stub" ? (
            <StubSource draft={draft} onDraft={setDraft} missing={missing} idPrefix={SERVER_ID} />
          ) : (
            <>
              <TextField
                label="zones.nameServer"
                help="zones.nameServerHelp"
                value={draft.nameServer}
                onChange={(nameServer) => setDraft({ ...draft, nameServer })}
                autoComplete="off"
              />
              {needsAddresses(draft.name, draft.nameServer) ? (
                <Field>
                  <FieldLabel htmlFor={addressesId}>{t("zones.addresses")}</FieldLabel>
                  <Textarea
                    id={addressesId}
                    value={draft.addresses}
                    onChange={(event) => setDraft({ ...draft, addresses: event.target.value })}
                    rows={3}
                    spellCheck={false}
                    autoComplete="off"
                    className="font-mono"
                    aria-describedby={`${addressesId}-help`}
                  />
                  <FieldDescription id={`${addressesId}-help`}>{t("zones.addressesHelp")}</FieldDescription>
                </Field>
              ) : null}
            </>
          )}
        </fieldset>
      </div>
      <DialogFooter>
        <Button type="button" variant="outline" disabled={busy} onClick={onClose}>
          {t("feedback.cancel")}
        </Button>
        <Button type="submit" disabled={busy} aria-busy={busy}>
          {t("zones.add")}
        </Button>
      </DialogFooter>
    </form>
  )
}
