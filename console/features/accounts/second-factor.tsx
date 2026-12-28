import { useQuery } from "@tanstack/react-query"
import { useEffect, useRef, useState } from "react"
import { useTranslation } from "react-i18next"

import { NavLink } from "@/components/nav/link"
import { Button } from "@/components/ui/button"
import { useSession } from "@/contexts/session"
import { FactorDrawer } from "@/features/accounts/factor-drawer"
import { tokensQuery } from "@/features/accounts/reads"
import { RenewCodesDrawer } from "@/features/accounts/renew-codes"
import { TurnFactorOffDrawer } from "@/features/accounts/turn-factor-off"
import { olderTokens } from "@/features/accounts/view"
import { readOwnRights } from "@/lib/api/session"
import { fewCodesPhrase } from "@/lib/few-codes"
import { formatHourOfDate } from "@/lib/format"
import { ACCOUNT_PATH } from "@/lib/navigation"
import { textOf } from "@/lib/phrase"
import { fewCodes } from "@/lib/session/store"

type Opened = "on" | "renew" | "off"

// "Second factor" of Your account: whether it is on, and what the user can do with it. The session says it.
// Another browser or an administrator can change it, and a login leaves it out where the server could not
// read it. So the part reads the session again as the page opens. The three drawers live here and not in the
// state that opens them, because a change of the state must not end the drawer that made it.
export function SecondFactor({ id, user }: { id: string; user: string }) {
  const { t } = useTranslation()
  const session = useSession()
  const [opened, setOpened] = useState<Opened | null>(null)
  const title = useRef<HTMLHeadingElement>(null)
  const turnOn = useRef<HTMLButtonElement>(null)
  const renew = useRef<HTMLButtonElement>(null)
  const turnOff = useRef<HTMLButtonElement>(null)
  useEffect(() => void readOwnRights(), [])
  const since = session?.secondFactorSince
  const left = session?.recoveryCodesLeft
  const few = fewCodes(session)
  const on = since !== undefined || left !== undefined
  const close = () => setOpened(null)
  return (
    <section aria-labelledby="second-factor" className="flex max-w-3xl flex-col items-start gap-3">
      <h2 ref={title} id="second-factor" tabIndex={-1} className="text-base font-semibold outline-none">
        {t("factor.title")}
      </h2>
      {on ? (
        <>
          <div className="flex flex-col gap-1 text-sm">
            <p>
              <span className="text-pine">{t("factor.on")}</span>
              {since === undefined ? null : ` ${t("factor.since", { time: formatHourOfDate(since * 1000) })}`}
            </p>
            {few !== null ? (
              <p className="text-ochre tabular-nums">{textOf(fewCodesPhrase(few), t)}</p>
            ) : left === undefined ? null : (
              <p className="tabular-nums">{t("factor.codesLeft", { count: left })}</p>
            )}
          </div>
          {since === undefined ? null : <OlderTokens id={id} since={since} />}
          <div className="flex flex-wrap gap-2">
            <Button ref={renew} variant="outline" onClick={() => setOpened("renew")}>
              {t("factor.renew")}
            </Button>
            <Button ref={turnOff} variant="outline" onClick={() => setOpened("off")}>
              {t("factor.turnOff")}
            </Button>
          </div>
        </>
      ) : (
        <>
          <p className="text-sm">{t("factor.off")}</p>
          <Button ref={turnOn} variant="outline" onClick={() => setOpened("on")}>
            {t("factor.turnOn")}
          </Button>
        </>
      )}
      {/* The button that opened a drawer is gone once the state changed. */}
      <FactorDrawer
        account={id}
        user={user}
        open={opened === "on"}
        onClose={close}
        finalFocus={() => turnOn.current ?? title.current}
      />
      <RenewCodesDrawer
        account={id}
        user={user}
        open={opened === "renew"}
        onClose={close}
        finalFocus={() => renew.current ?? title.current}
      />
      <TurnFactorOffDrawer
        account={id}
        open={opened === "off"}
        onClose={close}
        finalFocus={() => turnOff.current ?? turnOn.current ?? title.current}
      />
    </section>
  )
}

// The tokens that are older than the factor: somebody who had the password can have made one, and a token
// needs no code. The tab "Tokens" lists them and revokes them. A read that failed says nothing here, because
// that tab says it.
function OlderTokens({ id, since }: { id: string; since: number }) {
  const { t } = useTranslation()
  const { data: tokens, dataUpdatedAt } = useQuery(tokensQuery())
  const count = tokens === undefined ? 0 : olderTokens(tokens, id, since, dataUpdatedAt)
  if (count === 0) return null
  return (
    <p className="text-sm">
      {t("factor.olderTokens", { count })}{" "}
      <NavLink to={ACCOUNT_PATH} search={{ tab: "tokens" }} className="underline underline-offset-4">
        {t("factor.toTokens")}
      </NavLink>
    </p>
  )
}
