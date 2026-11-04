import { useId } from "react"
import { useTranslation } from "react-i18next"

import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select"
import { PAGE_SIZES, type PageSize } from "@/lib/polling/log-filters"

type PagerProps = {
  size: PageSize
  onSize: (size: PageSize) => void
  // The user just picked a size, and the panel mounted again, so the select
  // takes the focus. `onFocused` ends that.
  focus: boolean
  onFocused: () => void
}

// The pager under the table of the query log, as the pager of the records
// of a zone: "Rows per page" at the left.
export function Pager({ size, onSize, focus, onFocused }: PagerProps) {
  const { t } = useTranslation()
  const sizeId = useId()
  return (
    <div className="flex items-center gap-2">
      <label htmlFor={sizeId} className="text-muted-foreground text-sm">
        {t("queries.pages.size")}
      </label>
      <NativeSelect
        id={sizeId}
        size="sm"
        value={String(size)}
        autoFocus={focus}
        onFocus={onFocused}
        onChange={(event) => {
          const next = PAGE_SIZES.find((each) => String(each) === event.target.value)
          if (next !== undefined) onSize(next)
        }}
      >
        {PAGE_SIZES.map((each) => (
          <NativeSelectOption key={each} value={each}>
            {each}
          </NativeSelectOption>
        ))}
      </NativeSelect>
    </div>
  )
}
