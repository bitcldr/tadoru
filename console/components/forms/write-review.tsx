import { type ReactNode, useEffect, useId, useRef } from "react"
import { useTranslation } from "react-i18next"

import { FormDrawer, FormDrawerBody, FormDrawerCancel, FormDrawerFooter } from "@/components/forms/form-drawer"
import { CheckLines, RefusalLines } from "@/components/forms/list-parts"
import { Button } from "@/components/ui/button"
import type { Problem } from "@/lib/api/problem"
import type { CheckLine } from "@/lib/drafts/check"
import { placeOfProblem, type ProblemPlace } from "@/lib/drafts/problems"
import { problemText } from "@/lib/feedback/problem-message"
import { reviewFooter, takesDone } from "@/lib/form-close"
import { errorKey, type Phrase, textOf } from "@/lib/phrase"

// One fact of the write under its line, with its label, such as "List" and
// the id. A value that is data, such as an id or a path, comes as it is, in
// the mono face where `mono` is set.
export type WriteFact = { label: Phrase; value: Phrase | string; mono?: boolean }

// A refusal of the server. `field` says that it names a field of the form,
// so the review shows it under the line of the change, and "Back" moves it
// under that field. Any other refusal shows above the change. `phrase` gives
// the words of the console for it, where it has its own, with the words of
// the server under them. `lines` gives more lines under them, such as the
// counts of a list that the server cannot use. `places` gives a label and a
// value each, such as "Line" and the number of the line of a file that an
// import cannot take. The file and the setting that the problem names follow
// them, as RefusalLines shows them. `text` stands in place of the words of the
// server, where those do not help a person. `action` comes last,
// such as the link to the Devices page for a refusal of clients.toml. The
// page keeps the problem in its state, so the focus moves only when a new
// refusal comes.
export type WriteRefusal = {
  problem: Problem
  field: boolean
  phrase: Phrase | null
  text?: string
  lines?: readonly Phrase[]
  places?: readonly ProblemPlace[]
  action?: ReactNode
}

// The line of an unknown outcome or of a stale read. "Read again" follows the
// line of an unknown outcome. The focus moves to the line when its key
// changes (errorKey), not at each render.
// `busy` holds "Read again" off while the read that it asked for runs. The
// button keeps the focus then. `first` puts the line above a refusal that
// shows with it, and gives the line the focus: the outcome is still unknown,
// and the refusal only says what stops the next try.
export type WriteNotice = { phrase: Phrase; onReadAgain?: () => void; busy?: boolean; first?: boolean }

// Where the review sits. After a form, it takes the place of the form in the
// drawer of the form. The page gives that drawer the title "Review your
// changes" while the review shows. The review gives onBack to its footer, so
// "Back", Escape, a click outside, the close button and a swipe go back to
// the form, which keeps its inputs. The review loses nothing that the user
// typed, so it gives no backLoses. The review of a delete has no form, so it
// opens a drawer of its own, and "Back" and each close close it.
export type WriteFrom =
  | { kind: "form"; open: boolean; onBack: () => void }
  | {
      kind: "alone"
      open: boolean
      onClose: () => void
      // Where the focus goes as the drawer closes, such as "Add a list" after
      // a delete that removed the row of its menu.
      finalFocus?: () => HTMLElement | boolean | null
    }

type WriteReviewProps = {
  from: WriteFrom
  // The change, in the form of the lines of settings.list, such as "Add ours".
  line: Phrase
  facts: readonly WriteFact[]
  // Lines under the facts, such as what a delete stops.
  notes?: readonly Phrase[]
  // The key of the button of the write, such as "Upload and save".
  action: string
  // The write removes something, such as "Delete list and file".
  destructive?: boolean
  sending: boolean
  // Why the write cannot send now, such as a change in the draft of the page.
  // The line names the cause, and the button of the write is off.
  blocked: Phrase | null
  refusal: WriteRefusal | null
  notice: WriteNotice | null
  // The lines of the dry run of a write that has one, such as a change of
  // the kind of a zone: the answer of the check, first. A write with no dry
  // run gives none.
  check?: readonly CheckLine[]
  // The write waits while the page asks the server about an unknown outcome, such as the history
  // of a command after "Read again". Its button is marked off and takes no click.
  hold?: boolean
  onSend: () => void
}

// The review before a write of its own route: an upload, the delete of an
// uploaded list or an import. It has the order of ListsReview, so it reads
// like the review of a draft: a refusal that names no field, the line of an
// unknown outcome or of a stale read in ochre, then the change as one item
// of a bordered list, with its facts under it. A refusal that names a field
// shows under the line of the change. The focus moves to a refusal and to
// the line of an unknown outcome as they come. A write with a dry run, such
// as a change of the kind of a zone, gives the lines of its check, which show
// first. The other writes have none, so their review shows no line about a
// check. While the write sends, its
// button says "Saving", "Back" is off, and nothing closes the drawer. A
// refusal keeps the button on, so a fix of the cause can send again.
export function WriteReview({ from, ...props }: WriteReviewProps) {
  const { t } = useTranslation()
  const review = {
    ...props,
    // A click while the drawer slides out sends nothing.
    onSend: () => {
      if (takesDone(from.open)) props.onSend()
    },
  }
  if (from.kind === "form") return <ReviewView review={review} onBack={from.onBack} />
  return (
    <FormDrawer
      open={from.open}
      title={t("settings.reviewTitle")}
      // The review has no field to take the focus, so the drawer names the
      // change for a screen reader (aria-describedby). It shows in the list.
      description={<span className="sr-only">{t(props.line.key, props.line.values)}</span>}
      // While the write sends, the drawer holds every close but the back
      // gesture of Android, which it cannot hold. Then the page closes too.
      onClose={from.onClose}
      finalFocus={from.finalFocus}
    >
      <ReviewView review={review} />
    </FormDrawer>
  )
}

type ViewProps = {
  review: Omit<WriteReviewProps, "from">
  // "Back" after a form. Without it, "Back" closes the drawer.
  onBack?: () => void
}

function ReviewView({ review, onBack }: ViewProps) {
  const {
    line,
    facts,
    notes = [],
    action,
    destructive = false,
    sending,
    blocked,
    refusal,
    notice,
    hold,
    onSend,
  } = review
  const { check = [] } = review
  const { t } = useTranslation()
  const id = useId()
  const ids = { refusal: `${id}-refusal`, notice: `${id}-notice`, change: `${id}-change`, blocked: `${id}-blocked` }
  // After a form, the button that showed the review is gone, so the change
  // takes the focus and a screen reader reads it.
  const first = useRef(onBack !== undefined)
  useEffect(() => {
    if (first.current) document.getElementById(ids.change)?.focus()
  }, [ids.change])
  // Stable values: the problem that the page keeps, and the key of the line.
  // A page builds the refusal and the notice at each render.
  const problem = refusal?.problem ?? null
  const noticeKey = errorKey(notice?.phrase ?? null)
  const noticeFirst = notice?.first === true
  useEffect(() => {
    const target = problem !== null && !noticeFirst ? ids.refusal : noticeKey !== null ? ids.notice : null
    if (target !== null) document.getElementById(target)?.focus()
  }, [problem, noticeKey, noticeFirst, ids.refusal, ids.notice])

  const above = refusal !== null && !refusal.field ? refusal : null
  const under = refusal !== null && refusal.field ? refusal : null
  const noticeLine = notice ? (
    <div className="flex flex-col items-start gap-2">
      <p id={ids.notice} tabIndex={-1} className="text-ochre text-sm outline-none">
        {t(notice.phrase.key, notice.phrase.values)}
      </p>
      {notice.onReadAgain ? (
        <Button
          type="button"
          variant="outline"
          size="sm"
          className="aria-disabled:opacity-50"
          disabled={sending}
          // A busy button keeps the focus, so it is marked off and takes
          // no click, and is not disabled, which would drop the focus.
          aria-disabled={notice.busy === true ? true : undefined}
          aria-busy={notice.busy === true ? true : undefined}
          onClick={notice.busy === true ? undefined : notice.onReadAgain}
        >
          {t("settings.readAgain")}
        </Button>
      ) : null}
    </div>
  ) : null
  return (
    <div className="flex min-h-0 flex-1 flex-col">
      <FormDrawerBody className="gap-3">
        <CheckLines lines={check} />
        {noticeFirst ? noticeLine : null}
        {above ? (
          <div id={ids.refusal} tabIndex={-1} className="outline-none">
            {above.phrase === null && !above.lines?.length && !above.places?.length ? (
              <div className="flex flex-col gap-2">
                <RefusalLines problem={above.problem} />
                {above.action}
              </div>
            ) : (
              <RefusalWords refusal={above} />
            )}
          </div>
        ) : null}
        {noticeFirst ? null : noticeLine}
        {/* Why the write waits, above the change, so it is in view. A line
            that comes after the user acts is a status, so a screen reader
            reads it, and it describes the button that it holds off. */}
        {blocked ? (
          <p id={ids.blocked} role="status" className="text-ochre text-sm">
            {t(blocked.key, blocked.values)}
          </p>
        ) : null}
        <ul id={ids.change} tabIndex={-1} className="divide-y rounded-lg border text-sm outline-none">
          <li className="flex flex-col gap-1.5 px-3 py-2">
            <span className="break-words">{t(line.key, line.values)}</span>
            {under ? (
              <div id={ids.refusal} tabIndex={-1} className="outline-none">
                <RefusalWords refusal={under} small />
              </div>
            ) : null}
            {facts.length > 0 ? (
              <dl className="grid grid-cols-[auto_minmax(0,1fr)] gap-x-3 gap-y-0.5 pl-3">
                {facts.map((fact, index) => (
                  <div key={`${fact.label.key}-${index}`} className="contents">
                    <dt className="text-muted-foreground">{t(fact.label.key, fact.label.values)}</dt>
                    <dd className={fact.mono ? "font-mono break-all" : "break-words"}>{textOf(fact.value, t)}</dd>
                  </div>
                ))}
              </dl>
            ) : null}
            {notes.map((note, index) => (
              <p key={`${note.key}-${index}`} className="break-words">
                {t(note.key, note.values)}
              </p>
            ))}
          </li>
        </ul>
      </FormDrawerBody>
      <FormDrawerFooter {...reviewFooter(sending)} destructive={destructive} onBack={onBack}>
        <FormDrawerCancel word="back" />
        {/* While the page asks the server about an unknown outcome (`hold`), the write waits, so
            a resend never crosses the answer. The button keeps its place and its focus. */}
        <Button
          type="button"
          variant={destructive ? "destructive" : "default"}
          className="aria-disabled:opacity-50"
          disabled={sending || blocked !== null}
          aria-busy={sending}
          aria-disabled={hold === true ? true : undefined}
          aria-describedby={blocked ? ids.blocked : undefined}
          onClick={hold === true ? undefined : onSend}
        >
          {sending ? t("settings.saving") : t(action)}
        </Button>
      </FormDrawerFooter>
    </div>
  )
}

// The words of a refusal, in crimson: the words of the console where it has
// its own, with the words of the server under them, then its other lines,
// the file and the setting that it names, each with its label, and its
// action.
function RefusalWords({ refusal, small = false }: { refusal: WriteRefusal; small?: boolean }): ReactNode {
  const { t } = useTranslation()
  const { problem, phrase, lines = [], action } = refusal
  const text = refusal.text ?? problemText(problem, t)
  const places = [...(refusal.places ?? []), ...placeOfProblem(problem)]
  return (
    <div className={`flex flex-col gap-1 break-words ${small ? "text-xs" : "text-sm"}`}>
      <div role="alert" className="flex flex-col gap-0.5">
        <p className="text-crimson">{phrase ? t(phrase.key, phrase.values) : text}</p>
        {phrase ? <p className="text-muted-foreground">{text}</p> : null}
        {lines.map((item, index) => (
          <p key={`${item.key}-${index}`} className="text-muted-foreground">
            {t(item.key, item.values)}
          </p>
        ))}
      </div>
      {places.length > 0 ? (
        <dl className="grid grid-cols-[auto_minmax(0,1fr)] gap-x-3 gap-y-0.5">
          {places.map((place) => (
            <div key={place.label} className="contents">
              <dt className="text-muted-foreground">{t(place.label)}</dt>
              <dd className="font-mono break-all">{place.value}</dd>
            </div>
          ))}
        </dl>
      ) : null}
      {action}
    </div>
  )
}
