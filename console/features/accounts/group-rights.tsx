import { useMutation } from "@tanstack/react-query"
import { useEffect, useRef, useState } from "react"
import { useTranslation } from "react-i18next"

import { Button } from "@/components/ui/button"
import { rightLines } from "@/features/accounts/group-view"
import { groupRights } from "@/features/accounts/reads"
import { RightsDialog } from "@/features/accounts/rights-form"
import { useFocusBack } from "@/hooks/use-focus-back"
import { type AccountGroup, readAccountGroups } from "@/lib/api/account-groups"
import { info, saved } from "@/lib/feedback/toast"
import { textOf } from "@/lib/phrase"

type GroupRightsProps = {
  group: AccountGroup
  // False while the panel closes.
  open: boolean
  // The form of the rights shows, from its open until it has slid out.
  onFormShown: (shown: boolean) => void
}

// The rights of the group of the panel, with "Edit rights". The form shows alone, and the panel comes back
// after it.
export function GroupRights({ group, open, onFormShown }: GroupRightsProps) {
  const { t } = useTranslation()
  const edit = useRef<HTMLButtonElement>(null)
  const [editing, setEditing] = useState(false)
  const focusBack = useFocusBack(edit)
  // A form that goes away while it is on screen leaves the panel shown.
  useEffect(() => () => onFormShown(false), [onFormShown])
  const { mutateAsync } = useMutation(groupRights())
  const rights = rightLines(group.rights)
  return (
    <>
      <div>
        <Button
          ref={edit}
          variant="outline"
          size="sm"
          onClick={() => {
            onFormShown(true)
            setEditing(true)
          }}
        >
          {t("rights.edit")}
        </Button>
      </div>
      {rights.length === 0 ? (
        <p className="text-muted-foreground text-sm">{t("groups.noRights")}</p>
      ) : (
        <dl className="grid grid-cols-[minmax(0,1fr)_auto] gap-x-6 gap-y-1 text-sm">
          {rights.map(({ what, level }) => (
            <div key={typeof what === "string" ? what : `${what.key} ${what.values.word ?? ""}`} className="contents">
              <dt className={typeof what === "string" ? "font-mono wrap-anywhere" : undefined}>{textOf(what, t)}</dt>
              <dd className="text-muted-foreground">{textOf(level, t)}</dd>
            </div>
          ))}
        </dl>
      )}
      <RightsDialog
        open={editing}
        title={t("rights.editOf", { name: group.name })}
        held={group}
        role={group.role}
        save={(next, tag) => mutateAsync({ id: group.id, rights: next, tag })}
        readAgain={async () => {
          const read = await readAccountGroups()
          return read.ok ? { ...read, data: read.data.find(({ id }) => id === group.id) ?? null } : read
        }}
        onSaved={() => saved(t("groups.rightsSaved", { name: group.name }))}
        onGone={() => info(t("groups.gone"))}
        onClose={() => setEditing(false)}
        onClosed={() => {
          onFormShown(false)
          if (open) focusBack()
        }}
      />
    </>
  )
}
