import { useEffect, useRef, useState } from "react"
import { useTranslation } from "react-i18next"

import { Button } from "@/components/ui/button"
import { useSession } from "@/contexts/session"
import { FactorDrawer } from "@/features/accounts/factor-drawer"
import { readOwnRights } from "@/lib/api/session"
import { formatHourOfDate } from "@/lib/format"

// "Second factor" of Your account: whether it is on, and "Turn on". The session says it. Another browser or an
// administrator can change it, and a login leaves it out where the server could not read it. So the part
// reads the session again as the page opens.
export function SecondFactor({ id, user }: { id: string; user: string }) {
  const { t } = useTranslation()
  const session = useSession()
  const [turning, setTurning] = useState(false)
  const title = useRef<HTMLHeadingElement>(null)
  const button = useRef<HTMLButtonElement>(null)
  useEffect(() => void readOwnRights(), [])
  const since = session?.secondFactorSince
  const left = session?.recoveryCodesLeft
  const on = since !== undefined || left !== undefined
  return (
    <section aria-labelledby="second-factor" className="flex max-w-3xl flex-col items-start gap-3">
      <h2 ref={title} id="second-factor" tabIndex={-1} className="text-base font-semibold outline-none">
        {t("factor.title")}
      </h2>
      {on ? (
        <div className="flex flex-col gap-1 text-sm">
          <p>
            <span className="text-pine">{t("factor.on")}</span>
            {since === undefined ? null : ` ${t("factor.since", { time: formatHourOfDate(since * 1000) })}`}
          </p>
          {left === undefined ? null : <p className="tabular-nums">{t("factor.codesLeft", { count: left })}</p>}
        </div>
      ) : (
        <>
          <p className="text-sm">{t("factor.off")}</p>
          <Button ref={button} variant="outline" onClick={() => setTurning(true)}>
            {t("factor.turnOn")}
          </Button>
        </>
      )}
      <FactorDrawer
        account={id}
        user={user}
        open={turning}
        onClose={() => setTurning(false)}
        // "Turn on" is gone once the factor is on.
        finalFocus={() => button.current ?? title.current}
      />
    </section>
  )
}
