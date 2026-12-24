import {
  RiCheckboxCircleFill,
  RiErrorWarningFill,
  RiLoader4Line,
  RiMoreLine,
  RiTimeFill,
  type RemixiconComponentType,
} from "@remixicon/react"
import { type ReactNode, useState } from "react"
import { useTranslation } from "react-i18next"

import { ProblemLines } from "@/components/feedback/states"
import { FormDrawer, FormDrawerBody, FormDrawerCancel, FormDrawerFooter } from "@/components/forms/form-drawer"
import { Button } from "@/components/ui/button"
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuTrigger } from "@/components/ui/dropdown-menu"
import type { Problem } from "@/lib/api/problem"
import { problemText } from "@/lib/feedback/problem-message"
import { type Check, type CheckLine, checkLines, type CheckTone } from "@/lib/drafts/check"
import type { ListChange } from "@/lib/drafts/list-changes"
import { placeOfProblem } from "@/lib/drafts/problems"
import { reviewFooter, takesDone } from "@/lib/form-close"

// The parts that the pages share which edit lists of tables, such as the
// sources of the Blocklists page and the names of the Rules page: the menu
// of a row, the line of a conflict, and the review with its save.

// `stays` says that a panel with the menu stays open after the item.
export type MenuItem = {
  label: string
  onClick: () => void
  destructive?: boolean
  disabled?: boolean
  stays?: boolean
}

// The menu of one row. `label` names the row for a screen reader, such as
// "Actions of ads.example.com". The button takes the focus mark "menu", so a
// page can move the focus back to it.
export function EntryMenu({ label, items }: { label: string; items: readonly MenuItem[] }) {
  return (
    <DropdownMenu>
      <DropdownMenuTrigger render={<Button variant="ghost" size="icon-sm" data-focus="menu" aria-label={label} />}>
        <RiMoreLine aria-hidden />
      </DropdownMenuTrigger>
      <DropdownMenuContent align="end" className="w-auto">
        {items.map((item) => (
          <DropdownMenuItem
            key={item.label}
            variant={item.destructive ? "destructive" : "default"}
            disabled={item.disabled}
            onClick={item.onClick}
          >
            {item.label}
          </DropdownMenuItem>
        ))}
      </DropdownMenuContent>
    </DropdownMenu>
  )
}

// The changes of one list. A review of more than one list gives each group
// its title, such as "Blocked names".
export type ChangeGroup = { title?: string; changes: ListChange[] }

type ReviewProps = {
  groups: ChangeGroup[]
  // The line under the title: what "Save changes" sends.
  about: string
  // The line about the comments of the file, that of blocking.toml
  // where the page gives none.
  comments?: string
  // The line that asks for a pick while a read of another list waits.
  pickFirst: string
  // The draft holds the tag of a read.
  ready: boolean
  // A read of another list waits for a pick, so the save waits too.
  conflict: boolean
  // A 409 of the last save: the page read the file again and kept the edits.
  stale: boolean
  saving: boolean
  unknown: boolean
  refusal: { problem: Problem; key: string | null } | null
  // The dry run of the review, with the key of the entry that a refusal names,
  // or null where the server has no dry run.
  check: { check: Check; key: string | null } | null
  onOpen: () => void
  onClose: () => void
  // Where the focus goes when the review closes: the menu button of a row
  // that a refusal of the check names, or the button that opened it.
  finalFocus: () => HTMLElement | boolean | null
  // Runs the save, and gives true where the review can close.
  onSave: () => Promise<boolean>
}

const TONES: Record<CheckTone, { icon: RemixiconComponentType; color: string }> = {
  busy: { icon: RiLoader4Line, color: "text-muted-foreground animate-spin motion-reduce:animate-none" },
  pine: { icon: RiCheckboxCircleFill, color: "text-pine" },
  crimson: { icon: RiErrorWarningFill, color: "text-crimson" },
  ochre: { icon: RiTimeFill, color: "text-ochre" },
}

// The lines of a check of the server above a review, each with the icon and
// the color of its tone, in one live region. No line draws nothing. The
// children follow the lines in the region, such as the count of the warnings.
export function CheckLines({ lines, children }: { lines: readonly CheckLine[]; children?: ReactNode }) {
  const { t } = useTranslation()
  if (lines.length === 0) return null
  return (
    <div role="status" className="flex flex-col gap-1">
      {lines.map((item) => {
        const { icon: Icon, color } = TONES[item.tone]
        return (
          <p key={item.phrase.key} className="flex items-center gap-2 text-sm">
            <Icon aria-hidden className={`size-4 shrink-0 ${color}`} />
            {t(item.phrase.key, item.phrase.values)}
          </p>
        )
      })}
      {children}
    </div>
  )
}

// "Review and save" and its review in the form drawer: one line for
// each change of each list, by entry, and the line about the comments of
// the file. "Save changes" sends the list. A refusal at a place shows the
// words of the server under the line of its entry, and any other one above
// the list, with the file and the setting that it names. As it opens, the
// review sends the dry run and shows its answer above the list, and a
// refusal of the check marks the line of its entry the same way. The answer
// never locks "Save changes". The review opens from the save bar,
// not from a form, so "Back" closes the drawer and the draft stays on the
// page. The review holds no change of its own, so each close is at once.
// While the save sends, nothing closes the drawer, and "Back" is off. The
// review closes when the save works.
export function ListsReview(props: ReviewProps) {
  const { groups, about, comments, pickFirst, ready, conflict, stale, saving, unknown, refusal, check } = props
  const { onOpen, onClose, onSave, finalFocus } = props
  const changes = groups.flatMap((group) => group.changes)
  const { t } = useTranslation()
  const [open, setOpen] = useState(false)
  const show = (next: boolean) => {
    if (saving) return
    setOpen(next)
    if (next) onOpen()
    else onClose()
  }
  async function save() {
    // A click while the drawer slides out sends nothing.
    if (!takesDone(open)) return
    if (await onSave()) setOpen(false)
  }
  // A new check wins over an older refusal of a save.
  const refused = check?.check.kind === "refused" ? { problem: check.check.problem, key: check.key } : null
  const marked = refused ?? refusal
  const named = marked !== null && changes.some((change) => change.key === marked.key)
  const above = check?.check.kind === "failed" ? check.check.problem : marked !== null && !named ? marked.problem : null
  const lines = checkLines(check?.check ?? null, changes.length)
  return (
    <>
      <Button disabled={changes.length === 0 || conflict} onClick={() => show(true)}>
        {t("settings.review")}
      </Button>
      <FormDrawer
        open={open}
        title={t("settings.reviewTitle")}
        description={about}
        onClose={() => show(false)}
        finalFocus={finalFocus}
      >
        <div className="flex min-h-0 flex-1 flex-col">
          <FormDrawerBody className="gap-3">
            <CheckLines lines={lines} />
            {above ? <RefusalLines problem={above} /> : null}
            {/* Why "Save changes" waits, above the list, so it is in view. */}
            {unknown ? <p className="text-ochre text-sm">{t("settings.unknown")}</p> : null}
            {stale ? <p className="text-ochre text-sm">{t("settings.check.stale")}</p> : null}
            {conflict ? (
              <p role="alert" className="text-ochre text-sm">
                {pickFirst}
              </p>
            ) : ready ? null : (
              <p role="alert" className="text-crimson text-sm">
                {t("settings.noRevision")}
              </p>
            )}
            {groups.map((group, index) => (
              <section key={group.title ?? index} className="flex flex-col gap-1.5">
                {group.title ? <h3 className="text-sm font-semibold">{group.title}</h3> : null}
                <ul className="divide-y rounded-lg border text-sm">
                  {group.changes.map((change) => (
                    <li key={`${change.kind}-${change.key}`} className="px-3 py-2">
                      <span className="break-words">{t(...line(change))}</span>
                      {marked !== null && marked.key === change.key ? (
                        <p className="text-crimson mt-1 text-xs break-words">{problemText(marked.problem, t)}</p>
                      ) : null}
                    </li>
                  ))}
                </ul>
              </section>
            ))}
            <p className="text-muted-foreground text-sm">{comments ?? t("settings.list.comments")}</p>
          </FormDrawerBody>
          <FormDrawerFooter {...reviewFooter(saving)}>
            <FormDrawerCancel word="back" />
            <Button
              type="button"
              disabled={saving || !ready || conflict}
              aria-busy={saving}
              onClick={() => void save()}
            >
              {saving ? t("settings.saving") : t("settings.save")}
            </Button>
          </FormDrawerFooter>
        </div>
      </FormDrawer>
    </>
  )
}

type ConflictProps = {
  // What came first, with the file and the revision, such as "Another change
  // of clients.toml came first, in revision 7."
  message: string
  revision: number | null
  onPick: (pick: "mine" | "theirs") => void
}

// The line above a list that waits for a pick after a newer read came over
// its edits: "Keep your list" or "Take the list of revision N".
// The three list pages use it, each with the words of its own file.
export function ConflictLine({ message, revision, onPick }: ConflictProps) {
  const { t } = useTranslation()
  return (
    <div role="status" className="flex flex-wrap items-center gap-3 text-sm">
      <p className="text-ochre">{message}</p>
      <Button variant="outline" size="sm" onClick={() => onPick("mine")}>
        {t("lists.keepMine")}
      </Button>
      <Button variant="outline" size="sm" onClick={() => onPick("theirs")}>
        {t("lists.takeTheirs", { revision: revision ?? "" })}
      </Button>
    </div>
  )
}

// A refusal that names no row: the words of the server, then the file and
// the setting that it names, each with its label. So a refusal of
// clients.toml shows the group that still names a removed source. The review
// shows it above its list, and the Blocklists page and the Rules page above
// their table and their tabs after "Back". A tab of the Rules page shows it
// above its list too, when "Find a name" hides the row that it names
// (hiddenRefusal). There it comes and goes as the user types, so it is drawn
// with `live` false and has no alert role.
export function RefusalLines({ problem, live = true }: { problem: Problem; live?: boolean }) {
  const { t } = useTranslation()
  const places = placeOfProblem(problem)
  return (
    <div className="flex flex-col gap-2">
      <ProblemLines problem={problem} live={live} />
      {places.length > 0 ? (
        <dl className="grid grid-cols-[auto_minmax(0,1fr)] gap-x-3 gap-y-0.5 text-sm">
          {places.map((place) => (
            <div key={place.label} className="contents">
              <dt className="text-muted-foreground">{t(place.label)}</dt>
              <dd className="font-mono break-all">{place.value}</dd>
            </div>
          ))}
        </dl>
      ) : null}
    </div>
  )
}

// The key and the values of the line of one change.
function line(change: ListChange): [string, Record<string, string | number>] {
  switch (change.kind) {
    case "add":
      return ["settings.list.add", { entry: change.name }]
    case "remove":
      return ["settings.list.remove", { entry: change.name }]
    case "move":
      return ["settings.list.move", { entry: change.name, from: change.from, to: change.to }]
    case "change":
      return ["settings.list.change", { entry: change.name, members: change.members.join(", ") }]
  }
}
