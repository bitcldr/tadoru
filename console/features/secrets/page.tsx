import { useQuery } from "@tanstack/react-query"
import { useMemo } from "react"
import { useTranslation } from "react-i18next"

import { Empty, Failure, Loading, StaleProblem } from "@/components/feedback/states"
import { NavLink } from "@/components/nav/link"
import { Page, PageHeader } from "@/components/shell/page-header"
import { Button } from "@/components/ui/button"
import { SecretTable } from "@/features/secrets/table"
import { secretRow } from "@/features/secrets/view"
import { secretListQuery } from "@/lib/api/secret-list"
import { ACCOUNTS_PATH } from "@/lib/navigation"

// Each secret of the server that no account holds: whether it is set and reads, and how old it is. The page
// changes nothing and shows no value. It reads on open and on "Read again".
export function SecretsPage() {
  const { t } = useTranslation()
  const { data, error, isFetching: reading, refetch, dataUpdatedAt: at } = useQuery(secretListQuery())
  const readAgain = () => void refetch()
  const rows = useMemo(() => data?.map(secretRow), [data])
  // The account is no administrator now, so the rows of an older answer go too.
  const closed = error?.status === 403
  return (
    <Page>
      <PageHeader
        title={t("secrets.title")}
        about={t("secrets.about")}
        actions={
          <Button variant="outline" size="sm" disabled={reading} onClick={readAgain}>
            {t("secrets.readAgain")}
          </Button>
        }
      />
      {closed ? (
        <Empty title={t("accounts.adminOnly")} />
      ) : rows === undefined ? (
        error && !reading ? (
          <Failure problem={error} onRetry={readAgain} busy={reading} />
        ) : (
          <Loading rows={10} className="h-10" />
        )
      ) : (
        <>
          <StaleProblem problem={error} />
          {rows.some(({ state }) => state === "unknown") ? (
            <p role="status" className="text-ochre max-w-prose text-sm">
              {t("secrets.unfinished")}
            </p>
          ) : null}
          <SecretTable rows={rows} at={at} />
          <div className="text-muted-foreground flex max-w-prose flex-col gap-2 text-sm">
            <p>{t("secrets.times")}</p>
            <p>
              {t("secrets.ofAccounts")}{" "}
              <NavLink to={ACCOUNTS_PATH} className="underline underline-offset-4">
                {t("nav.accounts")}
              </NavLink>
            </p>
          </div>
        </>
      )}
    </Page>
  )
}
