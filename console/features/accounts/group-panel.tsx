import type { ReactNode } from "react"
import { useTranslation } from "react-i18next"

import { DetailDrawer, DrawerActions } from "@/components/forms/side-drawer"
import { GroupItems } from "@/features/accounts/group-table"
import { rightLines } from "@/features/accounts/group-view"
import { rolePhrase } from "@/features/accounts/view"
import { useKept } from "@/hooks/use-kept"
import type { AccountGroup } from "@/lib/api/account-groups"
import { textOf } from "@/lib/phrase"

type GroupPanelProps = {
  // The group of the open panel, or null while it is closed.
  group: AccountGroup | null
  // Each item of the menu closes the panel for its form or its question.
  onEdit: (id: string) => void
  onDelete: (id: string) => void
  waiting: boolean
  onClose: () => void
}

// One group in full: its role, its members and each of its rights. It closes when the group leaves the
// list.
export function GroupPanel({ group, onEdit, onDelete, waiting, onClose }: GroupPanelProps) {
  const { t } = useTranslation()
  // The panel keeps its last group while it closes, so its text does not go away during the animation.
  const shown = useKept(group)
  return (
    <DetailDrawer
      open={group !== null}
      onClose={onClose}
      title={<span className="font-mono">{shown?.name ?? ""}</span>}
      description={t("groups.panel.about")}
      actions={
        shown === null ? null : (
          <DrawerActions label={t("groups.panel.actions")}>
            <GroupItems disabled={waiting} onEdit={() => onEdit(shown.id)} onDelete={() => onDelete(shown.id)} />
          </DrawerActions>
        )
      }
    >
      {shown === null ? null : <GroupBody group={shown} />}
    </DetailDrawer>
  )
}

function GroupBody({ group }: { group: AccountGroup }) {
  const { t } = useTranslation()
  const rights = rightLines(group.rights)
  return (
    <>
      <dl className="grid grid-cols-[auto_minmax(0,1fr)] gap-x-6 gap-y-2 text-sm">
        <dt className="text-muted-foreground">{t("groups.role")}</dt>
        <dd>
          {textOf(rolePhrase(group.role), t)}
          {group.role === "limited" ? <p className="text-muted-foreground">{t("groups.limitedHelp")}</p> : null}
        </dd>
      </dl>
      <Part title={t("groups.members")}>
        {group.members.length === 0 ? (
          <p className="text-muted-foreground text-sm">{t("groups.noMembers")}</p>
        ) : (
          <ul className="flex flex-col gap-1 font-mono text-sm wrap-anywhere">
            {group.members.map((member) => (
              <li key={member.id}>{member.name}</li>
            ))}
          </ul>
        )}
      </Part>
      <Part title={t("groups.rights")}>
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
      </Part>
    </>
  )
}

function Part({ title, children }: { title: string; children: ReactNode }) {
  return (
    <section className="flex flex-col gap-2 border-t pt-4">
      <h3 className="text-sm font-semibold">{title}</h3>
      {children}
    </section>
  )
}
