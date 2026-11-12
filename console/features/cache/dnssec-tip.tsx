import { useTranslation } from "react-i18next"

import { Popover, PopoverContent, PopoverTitle, PopoverTrigger } from "@/components/ui/popover"
import { VALIDATION_STATES } from "@/features/cache/view"

// The word DNSSEC, with a popup that says what DNSSEC tells, and then what
// each state means, one line each (the maintainer, 2026-11-07). A tap, a
// click, Enter or Space opens it, and a resting pointer opens nothing, as for
// every popup of help (decision 536). A dotted line under the word says that
// it opens. The popup scrolls inside
// where it is taller than the screen.
export function DnssecTip() {
  const { t } = useTranslation()
  return (
    <Popover>
      <PopoverTrigger
        render={
          <button
            type="button"
            className="decoration-muted-foreground cursor-help underline decoration-dotted underline-offset-4"
          />
        }
      >
        {t("cache.dnssec")}
      </PopoverTrigger>
      <PopoverContent
        align="start"
        className="max-h-(--available-height) w-96 max-w-(--available-width) gap-2 overflow-y-auto p-3 text-sm"
      >
        <PopoverTitle className="font-semibold">{t("cache.dnssecTip")}</PopoverTitle>
        <dl className="flex flex-col gap-2">
          {VALIDATION_STATES.map((state) => (
            <div key={state}>
              <dt className="text-foreground">{t(`cache.validation.${state}`)}</dt>
              <dd className="text-muted-foreground">{t(`cache.validationInfo.${state}`)}</dd>
            </div>
          ))}
        </dl>
      </PopoverContent>
    </Popover>
  )
}
