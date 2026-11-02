import { useMutation, useQuery } from "@tanstack/react-query"
import { useNavigate } from "@tanstack/react-router"
import { useRef, useState } from "react"
import { useTranslation } from "react-i18next"

import { ProblemLines } from "@/components/feedback/states"
import { NameDialog } from "@/components/forms/name-dialog"
import { Button } from "@/components/ui/button"
import type { Problem } from "@/lib/api/problem"
import { settingsQuery } from "@/lib/api/settings"
import type { Pending } from "@/lib/drafts/draft"
import type { Entry } from "@/lib/drafts/list-changes"
import type { ListsBody } from "@/lib/drafts/lists-draft"
import { listsSave } from "@/lib/drafts/lists-save"
import { notify } from "@/lib/feedback/toast"
import type { Phrase } from "@/lib/phrase"
import { afterRuleAdd, type RuleAction, ruleNames, ruleRead, startRuleAdd } from "@/features/query-log/rule-add"

// "Allow this name" or "Block this name", and its dialog. The dialog reads
// blocking.toml as it opens, and "Add" saves the one name at once, through
// the mutation of the Rules page: the same tag, key, conflict and toasts. The
// page shows the button only to a role that may write (ADR-007).
export function RuleButton({ action }: { action: RuleAction }) {
  const { t } = useTranslation()
  const navigate = useNavigate()
  // The time of the open, or null while the dialog is closed. `stamp` holds
  // it for a save that settles after a close.
  const [openedAt, setOpenedAt] = useState<number | null>(null)
  const stamp = useRef<number | null>(null)
  // Only a read at or after the floor fills the dialog: the time of the
  // open, then the time of the last conflict (ruleRead).
  const [floor, setFloor] = useState(0)
  const [line, setLine] = useState<Phrase | null>(null)
  const [refusal, setRefusal] = useState<Problem | null>(null)
  const pending = useRef<Pending<ListsBody> | null>(null)
  const query = useQuery({ ...settingsQuery("blocking"), enabled: openedAt !== null })
  const saver = useMutation(listsSave())
  const read = ruleRead(query, floor)
  const { list } = action
  const busy = saver.isPending || read.kind === "waiting"

  function open() {
    const now = Date.now()
    stamp.current = now
    pending.current = null
    setLine(null)
    setRefusal(null)
    setFloor(now)
    setOpenedAt(now)
  }

  function close() {
    stamp.current = null
    setOpenedAt(null)
  }

  // The save has no signal of the page, so it ends and shows its toast even
  // where the sheet closed while it ran. A save that settles after its
  // dialog closed, or after a new open, changes nothing in the dialog.
  async function add(entry: Entry) {
    if (read.kind !== "ready") {
      void query.refetch()
      return
    }
    const start = startRuleAdd(read.read, list, entry, pending.current)
    if (start === null) {
      setLine({ key: "queries.rule.line.noRevision", values: {} })
      return
    }
    setLine(null)
    setRefusal(null)
    const name = String(entry.name ?? "")
    const mine = stamp.current
    await saver.mutateAsync({
      body: start.body,
      etag: start.etag,
      key: start.key,
      settle: (outcome) => {
        const step = afterRuleAdd(start, outcome, list, name)
        notify(step.notices, t, () => ({
          label: t("queries.rule.show"),
          onClick: () => void navigate({ to: "/rules/", search: { tab: list } }),
        }))
        if (stamp.current !== mine) return
        pending.current = step.pending
        if (step.readAgain) setFloor(Date.now())
        if (step.close) close()
        setLine(step.line)
        setRefusal(step.refusal)
      },
    })
  }

  const names = read.kind === "ready" ? ruleNames(read.read.settings, list) : { taken: [], other: [] }
  return (
    <>
      <Button variant="outline" onClick={open}>
        {t(`queries.rule.${list}`)}
      </Button>
      {openedAt === null ? null : (
        <NameDialog
          key={openedAt}
          list={list}
          entry={undefined}
          start={action.name}
          taken={names.taken}
          removed={[]}
          other={names.other}
          words={{
            title: t(`queries.rule.${list}`),
            about: t(`queries.rule.about.${list}`),
            done: t(`queries.rule.add.${list}`),
          }}
          busy={busy}
          lines={
            <>
              <ProblemLines problem={read.kind === "failed" ? read.problem : refusal} />
              {line === null ? null : (
                <p role="status" className="text-ochre text-sm font-medium">
                  {t(line.key, line.values)}
                </p>
              )}
            </>
          }
          onClose={close}
          onDone={(entry) => void add(entry)}
        />
      )}
    </>
  )
}
