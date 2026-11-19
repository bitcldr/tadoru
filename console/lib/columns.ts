// The classes of a column layout (ColumnLayout of components/forms/column-layout.tsx, ADR-085).
// From the width of its count in the nearest container, the fields stand in equal columns that
// share the full width of the layout, and each cell fills its column. A column is
// `minmax(0, 1fr)`, so a long word does not make it wider than the others. Narrower, the fields
// stand in one column. The grid fills each row from left to right, in the order of the source, so
// no class here moves a field out of that order.

// The counts of columns that a layout can take.
export type ColumnCount = 2 | 3 | 4

// The width of the container from which each count of columns starts: two from 56rem (`@4xl`, the
// width of the two columns of the settings forms, ADR-025), three from 72rem (`@6xl`) and four from
// 80rem (`@7xl`), so that more columns wait for more width. Whole class names, so that Tailwind
// finds each one in this file. `max-w-none` lifts, at the same width, a cap that the caller sets for
// the one column, so the columns reach the full width of the container.
const COLUMNS: Record<ColumnCount, string> = {
  2: "@4xl:max-w-none @4xl:grid-cols-2",
  3: "@6xl:max-w-none @6xl:grid-cols-3",
  4: "@7xl:max-w-none @7xl:grid-cols-4",
}

export function columnClasses(count: ColumnCount): string {
  return `grid w-full items-start gap-5 ${COLUMNS[count]}`
}
