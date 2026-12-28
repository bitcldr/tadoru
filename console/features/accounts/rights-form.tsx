import { type FormEvent, useEffect, useId, useState } from "react"
import { useTranslation } from "react-i18next"

import { ProblemLines } from "@/components/feedback/states"
import { FormDrawer, FormDrawerBody, FormDrawerCancel, FormDrawerFooter } from "@/components/forms/form-drawer"
import { Button } from "@/components/ui/button"
import type { Busy } from "@/features/accounts/form"
import { sectionPhrase } from "@/features/accounts/group-view"
import {
  isStale,
  isUnknown,
  type Moved,
  rebase,
  refusedRow,
  type RightsDraft,
  rightsDraft,
  rightsOfDraft,
  sameRights,
  zoneMistake,
} from "@/features/accounts/rights-draft"
import { PartsField, type RowError, ZonesField } from "@/features/accounts/rights-fields"
import { useRefusalFocus } from "@/features/accounts/use-refusal-focus"
import { rolePhrase } from "@/features/accounts/view"
import { useUnmountSignal } from "@/hooks/use-unmount-signal"
import type { RightsList, TaggedRights } from "@/lib/api/account-groups"
import type { Result } from "@/lib/api/client"
import type { Problem } from "@/lib/api/problem"
import { problemText } from "@/lib/feedback/problem-message"
import { takesDone } from "@/lib/form-close"
import { textOf } from "@/lib/phrase"

type RightsDialogProps = {
  open: boolean
  // It names who has the rights, such as "Edit rights of dns-team".
  title: string
  // The own rights of the holder with their tag, as the page read them. The form keeps those of its open.
  held: TaggedRights
  // The role of the holder. What it gives stands beside each choice.
  role: string
  save: (rights: RightsList, tag: string) => Promise<Result<unknown>>
  // Reads the rights again after somebody else changed them. Null where the holder is gone.
  readAgain: () => Promise<Result<TaggedRights | null>>
  // The save worked, or the holder is gone. The form closes itself after it.
  onSaved: () => void
  onGone: () => void
  onClose: () => void
  // The drawer has slid out, so what opened it can come back and take the focus.
  onClosed: () => void
}

// The own rights of a group or of an account in the form drawer: a level for each part of the server, and
// one for each single zone. The save sends the whole set with the tag of its read. The form names no kind
// of holder, so the page gives the save, the read and the words.
export function RightsDialog({ open, title, onClose, onClosed, ...form }: RightsDialogProps) {
  // While the request runs, nothing closes the drawer.
  const [busy, setBusy] = useState(false)
  return (
    <FormDrawer open={open} title={title} onClose={onClose} onClosed={onClosed} finalFocus={() => false}>
      <RightsForm {...form} open={open} busy={busy} setBusy={setBusy} onClose={onClose} />
    </FormDrawer>
  )
}

// `open` is false while the drawer slides out: the form then sends nothing.
type RightsFormProps = Busy & Omit<RightsDialogProps, "title" | "onClosed">

function RightsForm({ open, held, role, busy, setBusy, onClose, ...page }: RightsFormProps) {
  const { t } = useTranslation()
  const id = useId()
  // A form that went during the send does not close the drawer that opened after it.
  const alive = useUnmountSignal()
  const { problemId, refused } = useRefusalFocus()
  const [base, setBase] = useState<TaggedRights>(held)
  const [draft, setDraft] = useState(() => rightsDraft(held.rights))
  // What somebody else changed, after a save that the server refused for it.
  const [moved, setMoved] = useState<readonly Moved[] | null>(null)
  const [problem, setProblem] = useState<Problem | null>(null)
  const [error, setError] = useState<RowError | null>(null)
  // The sets that went out in a save whose outcome is not known. The server can hold one of them, so the form
  // counts as edited, also where the draft is back at the rights of its read.
  const [lost, setLost] = useState<readonly RightsList[]>([])
  const edited = lost.length > 0 || !sameRights(base.rights, rightsOfDraft(draft))

  // The fields are off while the save runs, so the focus waits for its end. The focus brings only the control
  // in sight, so the words under it scroll in after it.
  useEffect(() => {
    if (error === null || busy) return
    document.getElementById(`${id}-${error.row}`)?.focus()
    document.getElementById(`${id}-${error.row}-error`)?.scrollIntoView({ block: "nearest" })
  }, [error, busy, id])

  function change(next: RightsDraft) {
    setDraft(next)
    setError(null)
  }

  // False where the search or the pages of the zones hide the row.
  function showAt(row: string, text: string): boolean {
    if (document.getElementById(`${id}-${row}`) === null) return false
    setError({ row, text })
    return true
  }

  function showOnTop(next: Problem) {
    setProblem(next)
    refused()
  }

  function refuse(answer: Problem) {
    const row = refusedRow(answer, draft)
    if (row === null) return showOnTop(answer)
    const what = "zone" in row ? row.zone.zone.trim() : textOf(sectionPhrase(row.section), t)
    const text = t("rights.refused", { what, words: problemText(answer, t) })
    if (!showAt("zone" in row ? row.zone.id : row.section, text)) showOnTop({ ...answer, detail: text })
  }

  // The server refused the save because somebody changed the rights. The edits stay, over the rights of now.
  async function takeNewer(sent: RightsList, lost: readonly RightsList[]): Promise<boolean> {
    const read = await page.readAgain()
    if (!read.ok) {
      showOnTop(read.problem)
      return false
    }
    if (read.data === null) {
      page.onGone()
      return true
    }
    const now = read.data.rights
    // An earlier save whose answer got lost did the work.
    if (sameRights(now, sent)) {
      page.onSaved()
      return true
    }
    setLost([])
    // The rights are those of an earlier save of this form, so nobody else changed them. The draft goes out
    // again as it shows.
    if (lost.some((set) => sameRights(now, set))) {
      setBase(read.data)
      return send(read.data, [])
    }
    const next = rebase(base.rights, read.data.rights, draft)
    setBase(read.data)
    setDraft(next.draft)
    setMoved(next.moved)
    refused()
    return false
  }

  // Sends the draft over a read of the rights. It gives true where the form can close.
  async function send({ tag }: TaggedRights, lost: readonly RightsList[]): Promise<boolean> {
    const rights = rightsOfDraft(draft)
    const answer = await page.save(rights, tag)
    if (answer.ok) page.onSaved()
    else if (answer.problem.status === 404) page.onGone()
    else if (isStale(answer.problem)) return takeNewer(rights, lost)
    else {
      if (isUnknown(answer.problem)) setLost([...lost, rights])
      refuse(answer.problem)
      return false
    }
    return true
  }

  async function onSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (!takesDone(open)) return
    const mistake = zoneMistake(draft)
    if (mistake !== null) {
      showAt(mistake.id, t(mistake.key))
      return
    }
    if (!edited) {
      onClose()
      return
    }
    setBusy(true)
    setProblem(null)
    setError(null)
    setMoved(null)
    const done = await send(base, lost).finally(() => setBusy(false))
    if (done && !alive().aborted) onClose()
  }

  // An administrator can do everything, so no line beside a choice says more.
  const shownRole = role === "admin" ? null : role
  const fields = { id, draft, role: shownRole, error, onChange: change }
  return (
    <form onSubmit={(event) => void onSubmit(event)} className="flex min-h-0 flex-1 flex-col">
      <FormDrawerBody>
        {moved === null ? (
          <ProblemLines problem={problem} id={problemId} />
        ) : (
          <MovedLines moved={moved} id={problemId} />
        )}
        {shownRole === null ? (
          <p className="text-sm">{t("rights.roleGivesAll", { role: textOf(rolePhrase(role), t) })}</p>
        ) : null}
        <fieldset disabled={busy} className="flex min-w-0 flex-col gap-6">
          <PartsField {...fields} />
          <ZonesField {...fields} />
        </fieldset>
      </FormDrawerBody>
      <FormDrawerFooter edited={edited} sending={busy}>
        <FormDrawerCancel />
        <Button type="submit" disabled={busy} aria-busy={busy}>
          {t("rights.save")}
        </Button>
      </FormDrawerFooter>
    </form>
  )
}

// The most changes that the list names, beside those of a right that the form keeps.
const MOVED_LINES = 10

// What somebody else changed since the form read the rights. The rights that the form keeps come first, each
// one of them, because the next save writes over that change.
function MovedLines({ moved, id }: { moved: readonly Moved[]; id: string }) {
  const { t } = useTranslation()
  const others = moved.filter(({ mine }) => mine === null)
  const lines = [...moved.filter(({ mine }) => mine !== null), ...others.slice(0, MOVED_LINES)]
  const more = moved.length - lines.length
  return (
    <div id={id} tabIndex={-1} role="alert" className="flex flex-col gap-1 text-sm outline-none">
      <p className="text-ochre">{t("rights.changed")}</p>
      <ul className="flex list-disc flex-col gap-0.5 pl-5 wrap-anywhere">
        {lines.map(({ what, level, mine }, index) => {
          const values = { what: textOf(what, t), level: textOf(level, t) }
          return (
            <li key={index}>
              {mine === null
                ? t("rights.movedTo", values)
                : t("rights.movedKept", { ...values, mine: textOf(mine, t) })}
            </li>
          )
        })}
        {more > 0 ? <li>{t("rights.movedMore", { count: more })}</li> : null}
      </ul>
    </div>
  )
}
