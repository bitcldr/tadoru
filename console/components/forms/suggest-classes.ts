// The classes of the popup, the list, an entry and a line of text of a field that takes free text and
// suggests entries (Autocomplete of Base UI), from components/ui/combobox.tsx, which takes no free text.
export const POPUP =
  "bg-popover text-popover-foreground ring-foreground/10 data-[side=bottom]:slide-in-from-top-2 data-[side=top]:slide-in-from-bottom-2 data-open:animate-in data-open:fade-in-0 data-open:zoom-in-95 data-closed:animate-out data-closed:fade-out-0 data-closed:zoom-out-95 relative max-h-(--available-height) w-(--anchor-width) max-w-(--available-width) origin-(--transform-origin) overflow-hidden rounded-lg shadow-md ring-1 duration-100"
export const LIST =
  "no-scrollbar max-h-[min(calc(--spacing(96)---spacing(9)),calc(var(--available-height)---spacing(9)))] scroll-py-1 overflow-y-auto overscroll-contain p-1 data-empty:p-0"
export const ITEM =
  "data-highlighted:bg-accent data-highlighted:text-accent-foreground relative flex w-full cursor-default flex-col items-start gap-0.5 rounded-md px-1.5 py-1 text-sm outline-hidden select-none"
export const NOTE = "text-muted-foreground px-2 py-2 text-sm"
