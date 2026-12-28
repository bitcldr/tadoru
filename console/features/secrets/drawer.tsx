import { useId } from "react"
import { useTranslation } from "react-i18next"

import { CopyArea } from "@/components/forms/copy-area"
import { DetailDrawer } from "@/components/forms/side-drawer"
import { NavLink } from "@/components/nav/link"
import { secretDetail, type SecretPage } from "@/features/secrets/detail"
import { AgeText, StateWord } from "@/features/secrets/state"
import { secretRow } from "@/features/secrets/view"
import { useKept } from "@/hooks/use-kept"
import type { ListedEntry } from "@/lib/api/secret-list"
import { formatDateTime } from "@/lib/format"
import { textOf } from "@/lib/phrase"

type SecretDrawerProps = {
  open: ListedEntry | null
  // The time of the read of the entry, for its age.
  at: number
  onClose: () => void
  finalFocus: () => HTMLElement | null
}

// One secret: what it is, what is wrong with it, and how to change it. It has no field, because no value of a
// secret comes to this page or goes from it.
export function SecretDrawer({ open, at, onClose, finalFocus }: SecretDrawerProps) {
  const { t } = useTranslation()
  // The panel keeps its last secret while it closes.
  const entry = useKept(open)
  return (
    <DetailDrawer
      open={open !== null}
      onClose={onClose}
      title={entry === null ? "" : textOf(secretRow(entry).label, t)}
      description={t("secrets.panelAbout")}
      finalFocus={finalFocus}
    >
      {entry === null ? null : <SecretBody entry={entry} at={at} />}
    </DetailDrawer>
  )
}

function SecretBody({ entry, at }: { entry: ListedEntry; at: number }) {
  const { t } = useTranslation()
  const id = useId()
  const row = secretRow(entry)
  const { about, wrong, fix, how, page, command } = secretDetail(entry)
  return (
    <>
      <p className="text-muted-foreground text-sm">{textOf(about, t)}</p>
      <dl className="grid grid-cols-[auto_minmax(0,1fr)] gap-x-6 gap-y-2 text-sm">
        <dt className="text-muted-foreground">{t("secrets.state")}</dt>
        <dd>
          <StateWord state={row.state} />
        </dd>
        {row.state === "set" ? (
          <>
            <dt className="text-muted-foreground">{t("secrets.changed")}</dt>
            <dd className="tabular-nums">
              <AgeText row={row} at={at} />
              {row.changedAt === null ? null : (
                <span className="text-muted-foreground block">{formatDateTime(row.changedAt)}</span>
              )}
            </dd>
          </>
        ) : null}
        <dt className="text-muted-foreground">{t("secrets.usedBy")}</dt>
        <dd className="wrap-anywhere">{textOf(row.scope, t)}</dd>
      </dl>
      {wrong === null ? null : (
        <div className="flex flex-col gap-2 text-sm">
          <p className="wrap-anywhere">{textOf(wrong, t)}</p>
          {fix === null ? null : <p>{textOf(fix, t)}</p>}
        </div>
      )}
      <section className="flex flex-col gap-3 text-sm">
        {how === null && command === null ? null : <h3 className="font-semibold">{t("secrets.howTitle")}</h3>}
        {how === null ? null : <p>{textOf(how, t)}</p>}
        {page === null ? null : (
          <p>
            <PageLink page={page} />
          </p>
        )}
        {command === null ? null : (
          <CopyArea key={command} id={`${id}-command`} label={t("secrets.command")} text={command} prose />
        )}
        <p className="text-muted-foreground">{t("secrets.docs")}</p>
      </section>
    </>
  )
}

function PageLink({ page }: { page: SecretPage }) {
  const { t } = useTranslation()
  const text = t("secrets.openPage", { page: t(page.page) })
  const className = "underline underline-offset-4"
  return page.to === "/settings/node/" ? (
    <NavLink to={page.to} search={{ setting: page.setting }} className={className}>
      {text}
    </NavLink>
  ) : (
    <NavLink to={page.to} className={className}>
      {text}
    </NavLink>
  )
}
