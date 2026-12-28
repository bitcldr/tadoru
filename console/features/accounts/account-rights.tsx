import { useMutation, useQuery } from "@tanstack/react-query"
import { type RefObject, useEffect, useRef, useState } from "react"
import { useTranslation } from "react-i18next"

import { PanelState, StaleProblem } from "@/components/feedback/states"
import { DetailDrawer } from "@/components/forms/side-drawer"
import { Button } from "@/components/ui/button"
import { rightsSum } from "@/features/accounts/group-view"
import { accountRights, accountRightsQuery } from "@/features/accounts/reads"
import { RightsDialog } from "@/features/accounts/rights-form"
import { RightsSum } from "@/features/accounts/rights-sum"
import { rolePhrase } from "@/features/accounts/view"
import { useFocusBack } from "@/hooks/use-focus-back"
import { useKept } from "@/hooks/use-kept"
import { type AccountRights, type AccountRow, readAccountRights } from "@/lib/api/accounts"
import { info, saved } from "@/lib/feedback/toast"
import { textOf } from "@/lib/phrase"

type AccountRightsPanelProps = {
  // The account of the open panel, or null while it is closed.
  account: AccountRow | null
  onClose: () => void
  // The tab of the list, which takes the focus where the account left the list and its row is gone.
  tab: RefObject<HTMLElement | null>
  // The open account left the list, so nothing else closed the panel.
  gone: boolean
}

// "Rights" of an account: its role and its groups, what it can do with what gives each right, and its own
// rights with "Edit own rights". It closes when the account leaves the list. The form shows alone: the panel
// hides while it is on screen, and comes back as it was.
export function AccountRightsPanel({ account, onClose, tab, gone }: AccountRightsPanelProps) {
  const { t } = useTranslation()
  // The panel keeps its last account while it closes, so its text does not go away during the animation.
  const shown = useKept(account)
  // True from the open of the form until it has slid out.
  const [formShown, setFormShown] = useState(false)
  return (
    <DetailDrawer
      open={account !== null}
      onClose={onClose}
      hidden={formShown}
      finalFocus={gone ? tab : undefined}
      title={t("rights.of", { name: shown?.name ?? "" })}
      description={t("rights.about")}
    >
      {shown === null ? null : (
        <PanelBody key={shown.id} account={shown} open={account !== null} onFormShown={setFormShown} />
      )}
    </DetailDrawer>
  )
}

type PanelBodyProps = {
  account: AccountRow
  // False while the panel closes.
  open: boolean
  onFormShown: (shown: boolean) => void
}

function PanelBody({ account, open, onFormShown }: PanelBodyProps) {
  const { data, error, isFetching, refetch } = useQuery(accountRightsQuery(account.id))
  return (
    <>
      {/* A read that failed after an earlier one worked keeps the rights. */}
      <StaleProblem problem={data ? error : null} />
      <PanelState
        panel={{ data: data ?? null, problem: error }}
        retry={{ onRetry: () => void refetch(), busy: isFetching }}
        loadingRows={4}
        loadingClass="h-10"
      >
        {(rights) => <Rights account={account} rights={rights} open={open} onFormShown={onFormShown} />}
      </PanelState>
    </>
  )
}

function Rights({ account, rights, open, onFormShown }: PanelBodyProps & { rights: AccountRights }) {
  const { t } = useTranslation()
  const { id, name } = account
  const { groups } = rights
  return (
    <>
      <dl className="grid grid-cols-[auto_minmax(0,1fr)] gap-x-6 gap-y-2 text-sm">
        <dt className="text-muted-foreground">{t("accounts.role")}</dt>
        <dd>{textOf(rolePhrase(rights.role), t)}</dd>
        <dt className="text-muted-foreground">{t("groups.title")}</dt>
        <dd className="wrap-anywhere">
          {groups.length === 0 ? (
            t("groups.none")
          ) : (
            <span className="font-mono">{groups.map((group) => group.name).join(", ")}</span>
          )}
        </dd>
      </dl>
      <section className="flex flex-col gap-2 border-t pt-4">
        <h3 className="text-sm font-semibold wrap-anywhere">{t("rights.canDo", { name })}</h3>
        {/* The server keeps the rights of an account that is off, and refuses each of its requests. */}
        {account.disabled_at === undefined ? null : <p className="text-sm">{t("rights.off")}</p>}
        <RightsSum rights={rights} name={name} />
      </section>
      <section className="flex flex-col gap-2 border-t pt-4">
        <h3 className="text-sm font-semibold">{t("rights.own")}</h3>
        <OwnPart id={id} name={name} rights={rights} open={open} onFormShown={onFormShown} />
      </section>
    </>
  )
}

type OwnPartProps = Omit<PanelBodyProps, "account"> & { id: string; name: string; rights: AccountRights }

// The own rights in one line, because the list above names each of them, and the form that changes them.
function OwnPart({ id, name, rights, open, onFormShown }: OwnPartProps) {
  const { t } = useTranslation()
  const edit = useRef<HTMLButtonElement>(null)
  const [editing, setEditing] = useState(false)
  const focusBack = useFocusBack(edit)
  // A form that goes away while it is on screen leaves the panel shown.
  useEffect(() => () => onFormShown(false), [onFormShown])
  const { mutateAsync } = useMutation(accountRights())
  const { own, role, effective } = rights
  const parts = rightsSum(own.rights).map((part) => textOf(part, t))
  return (
    <>
      <p className="text-muted-foreground text-sm">{t("rights.ownAbout")}</p>
      <p className="text-sm">{parts.length === 0 ? t("groups.none") : parts.join(", ")}</p>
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
          {t("rights.editOwn")}
        </Button>
      </div>
      <RightsDialog
        open={editing}
        title={t("rights.editOwnOf", { name })}
        held={own}
        // An administrator by a group can do everything too.
        role={effective.admin ? "admin" : role}
        save={(next, tag) => mutateAsync({ id, rights: next, tag })}
        readAgain={async () => {
          const read = await readAccountRights(id)
          if (read.ok) return { ...read, data: read.data.own }
          return read.problem.status === 404 ? { ok: true, data: null, etag: undefined } : read
        }}
        onSaved={() => saved(t("rights.savedAccount", { name }))}
        onGone={() => info(t("accounts.gone"))}
        onClose={() => setEditing(false)}
        onClosed={() => {
          onFormShown(false)
          if (open) focusBack()
        }}
      />
    </>
  )
}
