import { RiCloseLine } from "@remixicon/react"
import { Trans, useTranslation } from "react-i18next"

import { NavLink } from "@/components/nav/link"
import { Button } from "@/components/ui/button"
import { ACCOUNT_PATH } from "@/lib/navigation"
import { closeWrongCodes } from "@/lib/session/store"

type WrongCodesProps = {
  // How many wrong codes came with the right password before this login, or undefined.
  count: number | undefined
  // Runs after the user closes the notice, whose button had the focus.
  onClosed: () => void
}

// A warning at the top of each page after a login: somebody has the password of the user and
// guessed at the code. It stays on every page until the user closes it, because a login can go back
// to any page. It also stays over a reload. The text comes into the page together with the frame, so it is
// an alert: a screen reader reads a status only when its text changes later.
export function WrongCodes({ count, onClosed }: WrongCodesProps) {
  const { t } = useTranslation()
  if (count === undefined) return null
  return (
    <div className="border-ochre/40 bg-ochre/10 flex items-start gap-2 border-b px-4 py-2 text-sm">
      <p role="alert" className="min-w-0 flex-1 py-1">
        <Trans
          i18nKey="code.wrongBefore"
          count={count}
          components={{
            account: (
              <NavLink to={ACCOUNT_PATH} search={{ tab: "password" }} className="underline underline-offset-4">
                {null}
              </NavLink>
            ),
          }}
        />
      </p>
      <Button
        variant="ghost"
        size="icon-sm"
        aria-label={t("code.closeWrongBefore")}
        onClick={() => {
          closeWrongCodes()
          onClosed()
        }}
      >
        <RiCloseLine aria-hidden="true" />
      </Button>
    </div>
  )
}
