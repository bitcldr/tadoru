// The pages of a list that the console holds whole, such as the devices or
// the loaded records of a zone, as pure functions. Each feature keeps its own
// sizes, its rows and the words of its pager. The designs are in
// docs/03-filter/03-devices.md and docs/06-serve/01-zones.md.

// The page that the table shows. `start` is the index of its first item,
// and `end` is one past its last.
export type PagePlace = { index: number; pages: number; start: number; end: number; total: number }

// The place of the page `index` in `total` items, `size` a page. A page past
// the end, such as ?page=9 of a list of three pages, is the last page, and a
// page before the start is the first. No items give one empty page.
export function pagePlace(index: number, total: number, size: number): PagePlace {
  const pages = Math.max(1, Math.ceil(total / size))
  const shown = Math.min(Math.max(index, 0), pages - 1)
  const start = shown * size
  return { index: shown, pages, start, end: Math.min(total, start + size), total }
}

// The page that "Previous" and "Next" go to, or null where the button cannot
// go.
export function pageMoves(place: PagePlace): { previous: number | null; next: number | null } {
  return {
    previous: place.index > 0 ? place.index - 1 : null,
    next: place.index < place.pages - 1 ? place.index + 1 : null,
  }
}

// The page that holds the first item of the page that showed, after the
// user picks `size` items a page. So that item stays on screen.
export function pageOfStart(start: number, size: number): number {
  return Math.floor(start / size)
}
