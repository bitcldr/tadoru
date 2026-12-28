import { RiErrorWarningLine } from "@remixicon/react"
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { useEffect, useRef, useState } from "react"
import { useTranslation } from "react-i18next"

import { Ask } from "@/components/feedback/ask"
import { Loading } from "@/components/feedback/states"
import { HelpTip } from "@/components/forms/help-tip"
import { Button } from "@/components/ui/button"
import { Field, FieldDescription, FieldLabel } from "@/components/ui/field"
import { CONTROL, LABEL, ROW, TEXT } from "@/features/settings/field"
import { settingId, settingRowId } from "@/features/settings/find"
import {
  actionsHeld,
  type Doubt,
  DOUBT_BOUND_MS,
  doubtBound,
  type DoubtState,
  doubtState,
  doubtWords,
  IDENTITY_ROW,
  type IdentityAction,
  identityChange,
  identityMark,
  identityOutcome,
  identityQuery,
  identityRead,
  identityReads,
  type IdentityOutcome,
  identityRow,
  readsIdentity,
  askQuestion,
  nextQuestion,
  type Question,
  questionAsk,
  type ReplaceQuestion,
  replaceQuestion,
} from "@/features/settings/transfer-identity"
import { useKept } from "@/hooks/use-kept"
import { healthQuery } from "@/lib/api/health"
import type { IdentityAsk, TransferIdentity } from "@/lib/api/transfer-identity"
import { problemText } from "@/lib/feedback/problem-message"
import { notify } from "@/lib/feedback/toast"
import { formatHourOfDate } from "@/lib/format"
import { isAdmin, type Session } from "@/lib/session/store"
import { cn } from "@/lib/utils"

const WORDS = "settings.transferIdentity"

// The row "Transfer identity" of This node, after the PKCS #12 file and its password. It takes the
// two columns of a field, as the row of a secret does: the label with its help and the short text
// on the left, and the state and the buttons on the right. It is no field of the draft, and no part
// of it goes to the review, the save bar or the leave guard. A viewer sends no read, and a server
// without the route shows no row. The key never comes from the server, so the row shows its pin.
// The pin that the row holds is the pin in force only after a read: an answer that leaves the
// server open gives the row a doubt, which holds the buttons until a new read, and the question of
// a replace reads first, names the pin that goes and sends that pin, so the server replaces only
// the identity that the admin saw.
export function IdentityRow({ session }: { session: Session | null }) {
  const { t } = useTranslation()
  const client = useQueryClient()
  const query = useQuery({ ...identityQuery(), enabled: readsIdentity(session) })
  const read = identityRead(query.data, query.error)
  const row = identityRow(session, read)
  // The health gives the reason of an identity that does not read, with no words of the API, and
  // only to an admin.
  const unreadable = row.kind === "state" && row.state === "unreadable"
  const health = useQuery({ ...healthQuery(), enabled: unreadable && isAdmin(session) })
  const [doubt, setDoubt] = useState<Doubt | null>(null)
  const change = useMutation(identityChange(setDoubt))
  // One make or replace at a time, also where two clicks come before the next render.
  const running = useRef(false)
  const [question, setQuestion] = useState<Question | null>(null)
  // The question keeps its words while it fades out.
  const shown = useKept(question)
  // Once no change of before can still take, a read that starts from then on settles the doubt.
  useEffect(() => {
    if (doubt === null || doubt.bound !== undefined) return
    const timer = setTimeout(() => {
      setDoubt((now) => (now === doubt ? { ...doubt, bound: doubtBound(client) } : now))
    }, DOUBT_BOUND_MS)
    return () => clearTimeout(timer)
  }, [doubt, client])
  if (row.kind === "hidden") return null

  const id = settingId(IDENTITY_ROW)
  const label = t(`${WORDS}.label`)
  const found = doubt ? doubtState(doubt, read, identityReads(client)) : null
  // A settled doubt is no doubt any more.
  const doubtNow = doubt !== null && found !== null && found !== "settled" ? { doubt, state: found } : null
  const held = actionsHeld(change.isPending, doubtNow?.doubt ?? null, doubtNow?.state ?? null)
  const asking = shown ? replaceQuestion(shown) : null

  async function onRun(ask: IdentityAsk, before: string): Promise<IdentityOutcome | null> {
    if (running.current) return null
    running.current = true
    try {
      return identityOutcome(await change.mutateAsync({ ask, before }))
    } finally {
      running.current = false
    }
  }

  // The question reads the identity itself, so the key that goes is the one in force, and a read of
  // the page behind it never changes the pin that it shows and sends.
  function readInto(open: Question) {
    setQuestion(open)
    void query.refetch().then((result) => {
      const answer = identityRead(result.data, result.error)
      setQuestion((now) => (now === open ? { ...open, read: answer } : now))
    })
  }

  async function onMake() {
    const outcome = await onRun({ replace: false }, identityMark(read) ?? "")
    if (outcome) notify(outcome.notices, t)
  }

  // The replace of the open question, with the pin that it shows. The question stays open while it
  // runs, and after a refusal of another identity in force or an outcome that is not known.
  async function onReplace() {
    const open = question
    const ask = asking ? questionAsk(asking) : null
    if (open === null || ask === null) return
    const outcome = await onRun(ask, ask.pin ?? "")
    if (outcome === null) return
    const next = nextQuestion(open, ask, outcome.next)
    if (next === null) {
      setQuestion(null)
      notify(outcome.notices, t)
    } else if (next.moved) readInto(next)
    else setQuestion(next)
  }

  function onAction(action: IdentityAction) {
    if (held || running.current) return
    if (action === "replace") readInto(askQuestion(identityMark(read) ?? ""))
    else void onMake()
  }

  const readAgain = (
    <Button variant="outline" size="sm" disabled={query.isFetching} onClick={() => void query.refetch()}>
      {t("feedback.tryAgain")}
    </Button>
  )
  // A busy or failed row has its own "Try again", so the line of the doubt shows no button there.
  const doubtLine = (button: boolean) =>
    doubtNow ? (
      <DoubtLine
        before={doubtNow.doubt.before}
        state={doubtNow.state}
        words={doubtWords(doubtNow.state, read)}
        reading={button ? query.isFetching : null}
        onRead={() => void query.refetch()}
      />
    ) : null

  return (
    // The row takes the focus where a link of the health opens it (features/settings/use-find.ts).
    <Field id={settingRowId(IDENTITY_ROW)} aria-labelledby={`${id}-label`} className={cn(ROW, "border-l-transparent")}>
      <div className={LABEL}>
        <FieldLabel id={`${id}-label`}>{label}</FieldLabel>
        <HelpTip label={label} help={t(`${WORDS}.help`)} about={t("settings.about", { label })} />
      </div>
      <div className={CONTROL}>
        {row.kind === "viewer" ? (
          <p className="text-muted-foreground text-sm">{t(`${WORDS}.viewer`)}</p>
        ) : row.kind === "loading" ? (
          <div className="w-full max-w-sm">
            <Loading rows={1} className="h-6" />
          </div>
        ) : row.kind === "busy" ? (
          <div role="status" className="flex flex-col items-start gap-2 text-sm">
            <p className="text-ochre">{t(`${WORDS}.busy`)}</p>
            {doubtLine(false)}
            {readAgain}
          </div>
        ) : row.kind === "failed" || row.kind === "unopened" ? (
          <div role="alert" className="flex flex-col items-start gap-2 text-sm">
            <p className="text-crimson flex items-start gap-1.5">
              <RiErrorWarningLine aria-hidden className="mt-0.5 size-4 shrink-0" />
              {t(row.kind === "failed" ? `${WORDS}.unread` : `${WORDS}.unopened`)}
            </p>
            <p className="text-muted-foreground break-words">{problemText(row.problem, t)}</p>
            {doubtLine(false)}
            {readAgain}
          </div>
        ) : (
          <>
            {row.state === "made" && row.identity !== null ? (
              // A new pin is a new part, so "Pin copied" never stands beside a pin that was not copied.
              <IdentityFacts key={row.identity.public_key_sha256} identity={row.identity} />
            ) : row.state === "absent" ? (
              <p className="text-sm">{t(`${WORDS}.absent`)}</p>
            ) : (
              <div className="flex flex-col gap-0.5 text-sm">
                <p className="text-crimson flex items-start gap-1.5">
                  <RiErrorWarningLine aria-hidden className="mt-0.5 size-4 shrink-0" />
                  {t(`${WORDS}.unreadable`)}
                </p>
                <UnreadableReason admin={isAdmin(session)} reason={health.data?.transfer_identity?.reason} />
              </div>
            )}
            {doubtLine(true)}
            {row.adminOnly ? <p className="text-muted-foreground text-sm">{t(`${WORDS}.adminOnly`)}</p> : null}
            {row.actions.map((action, index) => (
              // Keyed by place, so the button keeps the focus when a make turns it into Replace.
              // aria-disabled and not disabled, so the focus stays on it while a change runs.
              <Button
                key={index}
                // The button takes the focus where a link of the health opens the row.
                id={index === 0 ? id : undefined}
                variant="outline"
                size="sm"
                className="aria-disabled:opacity-50"
                aria-disabled={held || undefined}
                aria-busy={change.isPending || undefined}
                onClick={() => onAction(action)}
              >
                {change.isPending ? t(`${WORDS}.running.${action}`) : t(`${WORDS}.${action}`)}
              </Button>
            ))}
          </>
        )}
      </div>
      <div className={TEXT}>
        <FieldDescription>{t(`${WORDS}.short`)}</FieldDescription>
      </div>
      <Ask
        open={question !== null}
        onOpenChange={(open) => {
          if (!open) setQuestion(null)
        }}
        question={t(`${WORDS}.replaceAsk`)}
        description={asking ? questionWords(asking, t) : undefined}
        action={t(`${WORDS}.replace`)}
        ready={asking !== null && questionAsk(asking) !== null}
        // The page closes the question after the answer, or keeps it for the next step.
        stays
        busy={change.isPending}
        live
        onConfirm={() => void onReplace()}
        finalFocus={() => backFocus(id)}
      />
    </Field>
  )
}

type Translate = ReturnType<typeof useTranslation>["t"]

// Where the focus goes when the question closes: the first button of the row, or the row itself
// where a busy or failed read shows no button.
function backFocus(id: string): HTMLElement | null {
  const button = document.getElementById(id)
  if (button) return button
  const row = document.getElementById(settingRowId(IDENTITY_ROW))
  if (row && !row.hasAttribute("tabindex")) row.tabIndex = -1
  return row
}

// The words of the question: the read runs, the key that goes with its pin, why it cannot go, or the
// same pin again after an outcome that is not known. A refusal of an identity that is not the one
// that the replace named, or a pin that differs from the one that the row showed, is said first.
function questionWords(asking: ReplaceQuestion, t: Translate): string {
  if (asking.kind === "resend") {
    return asking.pin === null
      ? t(`${WORDS}.replaceResendUnreadable`)
      : t(`${WORDS}.replaceResend`, { pin: asking.pin })
  }
  if (asking.kind === "reading") return t(asking.moved ? `${WORDS}.replaceMovedReading` : `${WORDS}.replaceReading`)
  if (asking.kind === "blocked") {
    if (!asking.moved) return t(`${WORDS}.replaceBlocked`)
    return t(asking.absent ? `${WORDS}.replaceMovedAbsent` : `${WORDS}.replaceMovedBlocked`)
  }
  const goes =
    asking.pin === null
      ? t(`${WORDS}.replaceDescriptionUnreadable`)
      : t(`${WORDS}.replaceDescription`, { pin: asking.pin })
  if (asking.moved) {
    const first = asking.own ? "replaceMovedOwn" : asking.pin === null ? "replaceMovedNone" : "replaceMoved"
    return `${t(`${WORDS}.${first}`)} ${goes}`
  }
  return asking.changed ? `${t(`${WORDS}.replaceChanged`)} ${goes}` : goes
}

// What the page knows after an answer that left the server open, with the pin from before the
// change. `reading` is null where the row has its own button, and else whether a read runs, for
// "Read again" while a read can still tell more.
function DoubtLine(props: {
  before: string
  state: Exclude<DoubtState, "settled">
  words: string
  reading: boolean | null
  onRead: () => void
}) {
  const { before, state, words, reading, onRead } = props
  const { t } = useTranslation()
  return (
    <div role="status" className="flex flex-col items-start gap-1 text-sm">
      <p className={state === "changed" ? undefined : "text-ochre"}>{t(`${WORDS}.doubt.${words}`)}</p>
      <p className="text-muted-foreground">
        {before === "" ? (
          t(`${WORDS}.doubt.beforeNone`)
        ) : (
          <>
            {t(`${WORDS}.doubt.before`)} <span className="font-mono break-all">{before}</span>
          </>
        )}
      </p>
      {state === "changed" || reading === null ? null : (
        <Button variant="outline" size="sm" disabled={reading} onClick={onRead}>
          {t("settings.readAgain")}
        </Button>
      )}
    </div>
  )
}

// The reason of an identity that does not read, as the health gives it to an admin. An operator
// reads that an admin sees it.
function UnreadableReason({ admin, reason }: { admin: boolean; reason: string | undefined }) {
  const { t } = useTranslation()
  if (!admin) return <p className="text-muted-foreground">{t(`${WORDS}.reasonAdminOnly`)}</p>
  return reason ? <p className="text-muted-foreground break-words">{reason}</p> : null
}

// The pin of the key, with "Copy pin" where the browser has a clipboard, then the fingerprint of the
// certificate and its dates, each with its label. The clipboard needs a secure context, so a page
// over plain HTTP has no "Copy pin", and the user selects the text.
function IdentityFacts({ identity }: { identity: TransferIdentity }) {
  const { t } = useTranslation()
  const [copied, setCopied] = useState(false)
  const canCopy = typeof navigator !== "undefined" && navigator.clipboard !== undefined
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(identity.public_key_sha256)
      setCopied(true)
    } catch {
      setCopied(false)
    }
  }
  return (
    <dl className="flex w-full min-w-0 flex-col gap-2 text-sm">
      <div className="flex flex-col gap-0.5">
        <dt className="text-muted-foreground">{t(`${WORDS}.pin`)}</dt>
        <dd className="flex flex-wrap items-center gap-x-3 gap-y-1">
          <span className="font-mono break-all">{identity.public_key_sha256}</span>
          {canCopy ? (
            <Button type="button" variant="outline" size="sm" onClick={() => void copy()}>
              {copied ? t(`${WORDS}.copied`) : t(`${WORDS}.copy`)}
            </Button>
          ) : null}
        </dd>
      </div>
      <div className="flex flex-col gap-0.5">
        <dt className="text-muted-foreground">{t(`${WORDS}.fingerprint`)}</dt>
        <dd className="font-mono break-all">{identity.certificate_sha256}</dd>
      </div>
      <div className="flex flex-col gap-0.5">
        <dt className="text-muted-foreground">{t(`${WORDS}.valid`)}</dt>
        <dd className="tabular-nums">
          {t(`${WORDS}.validSpan`, {
            from: formatHourOfDate(identity.not_before * 1000),
            until: formatHourOfDate(identity.not_after * 1000),
          })}
        </dd>
      </div>
    </dl>
  )
}
