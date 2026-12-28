import { useMutation, useQueryClient } from "@tanstack/react-query"
import { useEffect, useEffectEvent, useRef, useState } from "react"
import { useTranslation } from "react-i18next"

import { Ask } from "@/components/feedback/ask"
import { ProblemLines } from "@/components/feedback/states"
import { FormDrawerBody, FormDrawerCancel, FormDrawerFooter } from "@/components/forms/form-drawer"
import { Button } from "@/components/ui/button"
import { readForLost, tsigKeyRemove } from "@/features/shared-keys/reads"
import { Algorithm, SecretCell } from "@/features/shared-keys/table"
import { UseLines } from "@/features/shared-keys/uses"
import { addedAt, type AddStep, type Before, type LostStep, lostStep, type SentKey } from "@/features/shared-keys/view"
import { useUnmountSignal } from "@/hooks/use-unmount-signal"
import type { KeyUse, Problem } from "@/lib/api/problem"
import { type TsigKey, tsigKeysQuery } from "@/lib/api/tsig-keys"
import { notify } from "@/lib/feedback/toast"

// The line of the view: the read, the line of lostStep, and the lines of "Try again" and of
// "Remove key".
type Line =
  | { kind: "reading" }
  | { kind: "step"; step: LostStep }
  | { kind: "runs" }
  | { kind: "inUse"; uses: readonly KeyUse[] }
  | { kind: "removeRuns" | "removeUncertain" | "removeUnwritten"; key: TsigKey }
  | { kind: "removeRefused"; key: TsigKey; problem: Problem }

type LostViewProps = {
  sent: SentKey
  before: Before
  // Sends the POST of the form once more, with the same name, algorithm and secret. Null where the form
  // has the secret no more: nothing went out, and the form asks for it again in place of this view.
  tryAgain: () => Promise<AddStep | null>
  // A step of "Try again" that leaves the view: the secret, a close, or a sure refusal for the form.
  onStep: (step: AddStep) => void
  // The form again, with its values, and the line of a key that a remove of this view took away.
  onBack: (line: "removed" | "gone" | null) => void
  onClose: () => void
  sending: boolean
  setSending: (sending: boolean) => void
}

// "Did the server add the key?": the answer of the add does not say whether the key is on the
// server, and the change can still run. The view reads the list once and says what it found. A key
// that the panel most likely made, with a secret that did not reach the console, gets "Remove key".
// No line offers it for a key that can be older than the send.
export function LostView({ sent, before, tryAgain, onStep, onBack, onClose, sending, setSending }: LostViewProps) {
  const { t } = useTranslation()
  const client = useQueryClient()
  const alive = useUnmountSignal()
  const title = useRef<HTMLHeadingElement>(null)
  const [line, setLine] = useState<Line>({ kind: "reading" })
  const [asking, setAsking] = useState(false)
  const { mutateAsync: remove } = useMutation(tsigKeyRemove())

  async function read() {
    setLine({ kind: "reading" })
    const result = await readForLost(() => client.fetchQuery({ ...tsigKeysQuery(), staleTime: 0 }))
    if (alive().aborted) return
    const step = lostStep(sent, before, result)
    if (step.kind === "given") {
      notify([step.notice], t)
      onClose()
      return
    }
    setLine({ kind: "step", step })
  }

  // The focus goes to the title at the open of the view, and the one read starts.
  const firstRead = useEffectEvent(() => void read())
  useEffect(() => {
    title.current?.focus()
    const first = setTimeout(firstRead, 0)
    return () => clearTimeout(first)
  }, [])

  async function again() {
    setSending(true)
    const step = await tryAgain()
    setSending(false)
    if (alive().aborted || step === null) return
    if (step.kind === "lost") void read()
    else if (step.kind === "runs") setLine({ kind: "runs" })
    else onStep(step)
  }

  async function removeKey(key: TsigKey) {
    setSending(true)
    const step = await remove(key.name)
    setSending(false)
    if (alive().aborted) return
    if (step.kind === "removed" || step.kind === "gone") onBack(step.kind)
    else if (step.kind === "inUse") setLine({ kind: "inUse", uses: step.uses })
    else if (step.kind === "busy") setLine({ kind: "removeRuns", key })
    else if (step.kind === "refused") setLine({ kind: "removeRefused", key, problem: step.problem })
    else if (step.kind === "unwritten") setLine({ kind: "removeUnwritten", key })
    else setLine({ kind: "removeUncertain", key })
  }

  const key = keyOf(line)
  return (
    <div className="flex min-h-0 flex-1 flex-col">
      <FormDrawerBody>
        <h2 ref={title} tabIndex={-1} className="font-semibold outline-none">
          {t("sharedKeys.lostTitle")}
        </h2>
        <div role="status" className="flex flex-col gap-3 text-sm">
          <LineWords line={line} name={sent.name} />
          {key === null ? null : <Facts entry={key} />}
        </div>
        {line.kind === "removeRefused" ? <ProblemLines problem={line.problem} /> : null}
        <div className="flex flex-wrap gap-2">
          {offersTryAgain(line) ? (
            <Button type="button" variant="outline" disabled={sending} onClick={() => void again()}>
              {t("sharedKeys.tryAgain")}
            </Button>
          ) : null}
          {offersReadAgain(line) ? (
            <Button type="button" variant="outline" disabled={sending} onClick={() => void read()}>
              {t("sharedKeys.readAgain")}
            </Button>
          ) : null}
          {line.kind === "step" && ["before", "unsure", "other"].includes(line.step.kind) ? (
            <Button type="button" variant="outline" disabled={sending} onClick={() => onBack(null)}>
              {t("sharedKeys.backToForm")}
            </Button>
          ) : null}
          {key !== null && offersRemove(line) ? (
            <Button type="button" variant="destructive" disabled={sending} onClick={() => setAsking(true)}>
              {t(line.kind === "removeUncertain" ? "sharedKeys.removeAgain" : "sharedKeys.remove")}
            </Button>
          ) : null}
        </div>
      </FormDrawerBody>
      <FormDrawerFooter edited={false} sending={sending}>
        <FormDrawerCancel word="close" />
      </FormDrawerFooter>
      {key === null ? null : (
        <Ask
          open={asking}
          onOpenChange={setAsking}
          question={t("sharedKeys.removeQuestion", { name: key.name })}
          description={t("sharedKeys.removeText")}
          action={t("sharedKeys.remove")}
          onConfirm={() => void removeKey(key)}
        />
      )}
    </div>
  )
}

// The entry whose facts the view shows, where a line has one.
function keyOf(line: Line): TsigKey | null {
  if (line.kind === "step") return "key" in line.step ? line.step.key : null
  return "key" in line ? line.key : null
}

function offersTryAgain(line: Line): boolean {
  return line.kind === "runs" || (line.kind === "step" && ["unknown", "unsettled", "not"].includes(line.step.kind))
}

function offersReadAgain(line: Line): boolean {
  return line.kind === "runs" || (line.kind === "step" && ["unknown", "not"].includes(line.step.kind))
}

function offersRemove(line: Line): boolean {
  if (line.kind === "step") return line.step.kind === "made"
  return ["removeRuns", "removeUncertain", "removeUnwritten", "removeRefused"].includes(line.kind)
}

const STEP_WORDS: Readonly<Record<LostStep["kind"], string>> = {
  unknown: "sharedKeys.lostUnknown",
  unsettled: "sharedKeys.lostUnsettled",
  not: "sharedKeys.lostNot",
  before: "sharedKeys.lostBefore",
  unsure: "sharedKeys.lostUnsure",
  other: "sharedKeys.lostOther",
  made: "sharedKeys.lostMade",
  given: "sharedKeys.lostGiven",
}

// The words of the line. An ochre line cannot tell, a crimson line names a key whose secret is
// lost, and a plain line says what the list holds.
function LineWords({ line, name }: { line: Line; name: string }) {
  const { t } = useTranslation()
  switch (line.kind) {
    case "reading":
      return <p className="text-muted-foreground">{t("sharedKeys.lostReading")}</p>
    case "runs":
    case "removeRuns":
      return <p className="text-ochre">{t("sharedKeys.lostRuns")}</p>
    case "inUse":
      return (
        <div className="flex flex-col gap-1">
          <p>{t("sharedKeys.inUse", { name })}</p>
          <UseLines uses={line.uses} className="flex flex-col gap-1" />
        </div>
      )
    case "removeUncertain":
      return <p className="text-ochre">{t("sharedKeys.removeUncertain", { name: line.key.name })}</p>
    case "removeUnwritten":
      return <p className="text-crimson">{t("sharedKeys.removeUnwritten", { name: line.key.name })}</p>
    case "removeRefused":
      return null
    case "step": {
      const words = t(STEP_WORDS[line.step.kind], { name })
      const tone = ["unknown", "unsettled", "not"].includes(line.step.kind)
        ? "text-ochre"
        : line.step.kind === "made"
          ? "text-crimson"
          : undefined
      return <p className={tone}>{words}</p>
    }
  }
}

// The facts of the entry on the server, with their labels, as in the table: "Added" tells the
// user the time of the key.
function Facts({ entry }: { entry: TsigKey }) {
  const { t } = useTranslation()
  return (
    <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1">
      <dt className="text-muted-foreground">{t("sharedKeys.name")}</dt>
      <dd className="font-mono break-all">{entry.name}</dd>
      <dt className="text-muted-foreground">{t("sharedKeys.algorithm")}</dt>
      <dd>
        <Algorithm name={entry.algorithm} />
      </dd>
      <dt className="text-muted-foreground">{t("sharedKeys.secret")}</dt>
      <dd>
        <SecretCell entry={entry} />
      </dd>
      <dt className="text-muted-foreground">{t("sharedKeys.added")}</dt>
      <dd className="tabular-nums">{addedAt(entry)}</dd>
    </dl>
  )
}
