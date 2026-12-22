import { useId } from "react"
import { useTranslation } from "react-i18next"

import { NavLink } from "@/components/nav/link"
import { useSession } from "@/contexts/session"
import { canOpen, DNS_CLIENT_PATH } from "@/lib/navigation"
import { canWrite } from "@/lib/session/store"

type NextStepsProps = {
  // True while the server has no blocklist, so adding one is a step.
  noLists: boolean
}

// The box over the cards while no device asked the server in the range: what to do so that the page
// has something to show. A step that the role cannot do is not there.
export function NextSteps({ noLists }: NextStepsProps) {
  const { t } = useTranslation()
  const titleId = useId()
  const role = useSession()?.identity.role ?? null
  const link = "underline underline-offset-4"
  return (
    <section aria-labelledby={titleId} className="flex flex-col gap-3 rounded-lg border border-dashed p-4">
      <h2 id={titleId} className="font-semibold">
        {t("overview.nextSteps.title")}
      </h2>
      <ol className="flex list-decimal flex-col gap-1.5 pl-5 text-sm">
        <li>{t("overview.nextSteps.point")}</li>
        {noLists && role !== null && canWrite(role) ? (
          <li>
            <NavLink to="/blocklists/" className={link}>
              {t("overview.nextSteps.addList")}
            </NavLink>{" "}
            {t("overview.nextSteps.addListWhy")}
          </li>
        ) : null}
        {role !== null && canOpen(role, DNS_CLIENT_PATH) ? (
          <li>
            <NavLink to={DNS_CLIENT_PATH} className={link}>
              {t("overview.nextSteps.ask")}
            </NavLink>{" "}
            {t("overview.nextSteps.askWhy")}
          </li>
        ) : null}
      </ol>
    </section>
  )
}
