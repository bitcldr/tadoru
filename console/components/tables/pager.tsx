import { RiArrowLeftSLine, RiArrowRightSLine } from "@remixicon/react"
import { useId } from "react"
import { useTranslation } from "react-i18next"

import { Button } from "@/components/ui/button"
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select"

type PagerProps<Size extends number> = {
  // The words of the page: the label of the <nav> and the label of the select of the size.
  words: { label: string; size: string }
  sizes: readonly Size[]
  size: Size
  onSize: (size: Size) => void
  // The user just picked a size, and the panel mounted again, so the select
  // takes the focus. `onFocused` ends that.
  focus: boolean
  onFocused: () => void
  // The rows come newest first, so the buttons say "Newer" and "Older".
  byTime: boolean
  // Each move is null where the pager cannot make it.
  onNewer: (() => void) | null
  onOlder: (() => void) | null
  onNewest: (() => void) | null
  // The newest page reads again, so "Back to newest" waits.
  busy: boolean
}

// The pager under a list that walks its pages with the cursors of the server
// (ADR-053), as the pager of the records of a zone: the size of a page at the
// left, and the moves at the right. After a move, the panel sends the focus
// to the rows one frame later. Until then, a button that turns off keeps the
// focus.
export function Pager<Size extends number>({
  words,
  sizes,
  size,
  onSize,
  focus,
  onFocused,
  byTime,
  onNewer,
  onOlder,
  onNewest,
  busy,
}: PagerProps<Size>) {
  const { t } = useTranslation()
  const sizeId = useId()
  return (
    <nav aria-label={words.label} className="flex flex-wrap items-center justify-between gap-x-4 gap-y-2">
      <div className="flex items-center gap-2">
        <label htmlFor={sizeId} className="text-muted-foreground text-sm">
          {words.size}
        </label>
        <NativeSelect
          id={sizeId}
          size="sm"
          value={String(size)}
          autoFocus={focus}
          onFocus={onFocused}
          onChange={(event) => {
            const next = sizes.find((each) => String(each) === event.target.value)
            if (next !== undefined) onSize(next)
          }}
        >
          {sizes.map((each) => (
            <NativeSelectOption key={each} value={each}>
              {each}
            </NativeSelectOption>
          ))}
        </NativeSelect>
      </div>
      <div className="flex flex-wrap items-center gap-2">
        <Button
          variant="outline"
          size="sm"
          disabled={onNewest === null || busy}
          focusableWhenDisabled
          onClick={() => onNewest?.()}
        >
          {t(byTime ? "pages.newest" : "pages.first")}
        </Button>
        <Button
          variant="outline"
          size="sm"
          disabled={onNewer === null}
          focusableWhenDisabled
          onClick={() => onNewer?.()}
        >
          <RiArrowLeftSLine aria-hidden="true" data-icon="inline-start" />
          {t(byTime ? "pages.newer" : "pages.previous")}
        </Button>
        <Button
          variant="outline"
          size="sm"
          disabled={onOlder === null}
          focusableWhenDisabled
          onClick={() => onOlder?.()}
        >
          {t(byTime ? "pages.older" : "pages.next")}
          <RiArrowRightSLine aria-hidden="true" data-icon="inline-end" />
        </Button>
      </div>
    </nav>
  )
}
