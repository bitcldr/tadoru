import { useTranslation } from "react-i18next"

import { Popover, PopoverContent, PopoverTitle, PopoverTrigger } from "@/components/ui/popover"
import { RESULT_WORDS } from "@/lib/query-rows"

// The name of the column Result, with a popup that says what each result word
// means (decision 241). Failed has a code after it, so its line here names the
// codes in place of one. A tap, a click, Enter or Space opens it, and a resting
// pointer opens nothing, as for every popup of help (decision 536). A dotted
// line under the name says that it opens. A
// phone has no column names, so there the path panel of a row says what its
// result means. The popup scrolls inside where it is taller than the screen.
export function ResultTip() {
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
        {t("queries.resultLabel")}
      </PopoverTrigger>
      <PopoverContent
        align="start"
        className="max-h-(--available-height) w-96 max-w-(--available-width) gap-2 overflow-y-auto p-3 text-sm"
      >
        <PopoverTitle className="font-semibold">{t("queries.resultTip")}</PopoverTitle>
        <dl className="flex flex-col gap-2">
          {RESULT_WORDS.map((word) => (
            <div key={word}>
              <dt className="text-foreground">
                {word === "failed" ? t("queries.resultTipFailed") : t(`queries.result.${word}`)}
              </dt>
              <dd className="text-muted-foreground">{t(`queries.resultInfo.${word}`)}</dd>
            </div>
          ))}
        </dl>
      </PopoverContent>
    </Popover>
  )
}
