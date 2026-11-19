import type { ComponentProps } from "react"

import { columnClasses, type ColumnCount } from "@/lib/columns"
import { cn } from "@/lib/utils"

// Fields in equal columns that stretch to the width of the form (ADR-085). Two columns start at
// 56rem of the nearest container, three at 72rem and four at 80rem. Put it inside an element with
// `@container`, such as the form, or inside a `FieldGroup`: the layout reads the width of that
// element, not of the screen. Narrower, the fields stand in one column. The children fill the
// cells row by row, in the order of the source. `className` adds to the classes, such as a cap of
// the one column (`max-w-2xl`) or the gap of the columns. It must not set `@4xl:max-w-*`,
// `@4xl:grid-cols-*` or the same at the width of its count: `cn` keeps the last of two such
// classes, so the cap or the columns of the caller replace those of the layout.
export function ColumnLayout({ columns, className, ...props }: ComponentProps<"div"> & { columns: ColumnCount }) {
  return <div {...props} className={cn(columnClasses(columns), className)} />
}
