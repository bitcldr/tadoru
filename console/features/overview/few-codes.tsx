import { useId } from "react"
import { useTranslation } from "react-i18next"

import { NavLink } from "@/components/nav/link"
import { buttonVariants } from "@/components/ui/button"
import { fewCodesPhrase } from "@/lib/few-codes"
import { ACCOUNT_PATH } from "@/lib/navigation"
import { textOf } from "@/lib/phrase"
import { cn } from "@/lib/utils"

// The warning that the account of the user has few recovery codes. It stands under the problems of the
// server, because it is about the user alone. `left` is null where nothing is to say.
export function FewCodes({ left }: { left: number | null }) {
  const { t } = useTranslation()
  const titleId = useId()
  if (left === null) return null
  return (
    <section aria-labelledby={titleId} className="border-ochre/40 flex flex-col gap-3 rounded-lg border p-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h2 id={titleId} className="text-ochre font-semibold">
          {t("factor.fewCodesTitle")}
        </h2>
        <NavLink
          to={ACCOUNT_PATH}
          search={{ tab: "password" }}
          // The section stands under the form of the password, so the page scrolls to it.
          hash="second-factor"
          className={cn(buttonVariants({ variant: "outline", size: "sm" }))}
        >
          {t("factor.toAccount")}
        </NavLink>
      </div>
      <p className="text-sm">{textOf(fewCodesPhrase(left), t)}</p>
    </section>
  )
}
