import { RiArrowLeftSLine, RiArrowRightSLine } from "@remixicon/react"
import { useId } from "react"
import { useTranslation } from "react-i18next"

import { ChoiceBox } from "@/components/forms/choice-box"
import { Button } from "@/components/ui/button"

type PagerProps<Size extends number> = {
  // The words of the page: the label of the <nav> and the label of the choice of the size.
  words: { label: string; size: string }
  sizes: readonly Size[]
  size: Size
  onSize: (size: Size) => void
  // The user just picked a size, and the panel mounted again, so the choice
  // box of the size takes the focus. `onFocused` ends that. A list whose
  // panel stays mounted keeps the focus on the box, and leaves both out.
  focus?: boolean
  onFocused?: () => void
  // The place of the page in a list that the console holds whole, such as
  // "51–100 of 128", beside the moves. A screen reader reads it after each move.
  place?: string
  // The rows come newest first, so the buttons say "Newer" and "Older".
  byTime?: boolean
  // Each move is null where the pager cannot make it.
  onNewer: (() => void) | null
  onOlder: (() => void) | null
  // "Back to newest" or "Back to the first page", for a list that the server
  // walks with cursors. Without it the pager has no such button: the place
  // says where the page is.
  onNewest?: (() => void) | null
  // The newest page reads again, so "Back to newest" waits.
  busy?: boolean
}

// A button that is off stays in the tab order (focusableWhenDisabled), so it
// has no `disabled` attribute, and the look of shadcn for an off button does
// not apply. Base UI marks it with data-disabled. Its words and its arrow turn
// gray, and the button itself stays opaque, so the ring of the focus keeps
// its full strength on a button that is off.
const MOVE = "data-disabled:pointer-events-none data-disabled:text-muted-foreground"

// The pager under a list: the size of a page at the left, and the place and
// the moves at the right. A list that the server walks with its cursors, such
// as the query log, has "Back to newest" and no place. A list that the console
// holds whole, such as the devices or the records of a zone, has its place and
// only "Previous" and "Next". After a move, the panel sends the focus to the
// rows. Until then, a button that turns off keeps the focus.
export function Pager<Size extends number>({
  words,
  sizes,
  size,
  onSize,
  focus = false,
  onFocused,
  place,
  byTime = false,
  onNewer,
  onOlder,
  onNewest,
  busy = false,
}: PagerProps<Size>) {
  const { t } = useTranslation()
  const sizeId = useId()
  return (
    <nav aria-label={words.label} className="flex flex-wrap items-center justify-between gap-x-4 gap-y-2">
      <div className="flex items-center gap-2">
        <label htmlFor={sizeId} className="text-muted-foreground text-sm">
          {words.size}
        </label>
        <ChoiceBox
          id={sizeId}
          size="sm"
          className="tabular-nums"
          value={String(size)}
          // The focus comes back to the choice that the user just made, after the panel
          // mounted again. It never moves on the first load of a page.
          // eslint-disable-next-line jsx-a11y/no-autofocus
          autoFocus={focus}
          onFocus={onFocused}
          choices={sizes.map((each) => ({ value: String(each), label: String(each) }))}
          onValueChange={(word) => {
            const next = sizes.find((each) => String(each) === word)
            if (next !== undefined) onSize(next)
          }}
        />
      </div>
      {/* The place and the buttons wrap as two groups on a phone, so the
          buttons stay together on their line. */}
      <div className="flex flex-wrap items-center gap-x-4 gap-y-2">
        {place === undefined ? null : (
          <p aria-live="polite" className="text-muted-foreground text-sm tabular-nums">
            {place}
          </p>
        )}
        <div className="flex flex-wrap items-center gap-2">
          {onNewest === undefined ? null : (
            <Button
              variant="outline"
              size="sm"
              className={MOVE}
              disabled={onNewest === null || busy}
              focusableWhenDisabled
              onClick={() => onNewest?.()}
            >
              {t(byTime ? "pages.newest" : "pages.first")}
            </Button>
          )}
          <Button
            variant="outline"
            size="sm"
            className={MOVE}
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
            className={MOVE}
            disabled={onOlder === null}
            focusableWhenDisabled
            onClick={() => onOlder?.()}
          >
            {t(byTime ? "pages.older" : "pages.next")}
            <RiArrowRightSLine aria-hidden="true" data-icon="inline-end" />
          </Button>
        </div>
      </div>
    </nav>
  )
}
