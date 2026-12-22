import type { Cell, Header, Row, RowData, Table, TableFeatures } from "@tanstack/react-table"
import { FlexRender } from "@tanstack/react-table"
import type { MouseEvent, ReactNode, Ref, RefCallback } from "react"

import { OPEN_ROW_CLASS, pressRow } from "@/components/tables/press-row"
import { cn } from "@/lib/utils"

// The class of the header and of the cells of one column, by the id of the column.
export type ColumnClass = { head?: string; cell?: string }

// How a table shows on a phone. "stack": the header row goes, and the cells of each row stack in
// the box of the row, as the class of the row and of each cell say. Each value that a phone shows
// without its header then takes a PhoneLabel. "keep": the
// header row and the columns stay, and a column that a phone hides says so in its class.
export type PhoneLayout = "stack" | "keep"

// The padding of the header and of the cells. "row": a row of data, 40 px high with one line of
// text, inside the 36 to 40 px that a row of the console takes, and higher where a cell wraps.
// "list": a short list in a panel, such as a top list of the overview. "line": a row whose
// class sets its height, such as a row of a virtual table. "wrap": a row of text that can wrap,
// such as a line of a log or the data of a record: 36 px high with one line, and each cell at the
// top of the row.
export type TableSize = "row" | "list" | "line" | "wrap"

// The padding of each size. `row` is the class of each row, and `stack` and `stackAbove` are the
// padding of a stacked row on a phone, which its cells drop: `stackAbove` where lines follow
// under the row.
type Size = {
  headRow: string
  head: string
  cell: string
  above: string
  row?: string
  stack: string
  stackAbove: string
}

const SIZE: Readonly<Record<TableSize, Size>> = {
  row: {
    headRow: "h-10",
    head: "px-3 whitespace-nowrap",
    cell: "px-3 py-2.5",
    above: "px-3 pt-2.5",
    stack: "max-md:px-3 max-md:py-2.5",
    stackAbove: "max-md:px-3 max-md:pt-2.5",
  },
  list: {
    headRow: "",
    head: "py-1.5",
    cell: "py-1.5",
    above: "pt-1.5",
    stack: "max-md:px-3 max-md:py-2.5",
    stackAbove: "max-md:px-3 max-md:pt-2.5",
  },
  line: {
    headRow: "h-10",
    head: "px-3",
    cell: "px-3",
    above: "px-3",
    stack: "max-md:px-3 max-md:py-2.5",
    stackAbove: "max-md:px-3 max-md:pt-2.5",
  },
  wrap: {
    headRow: "h-10",
    head: "px-3 whitespace-nowrap",
    cell: "px-3 py-2",
    above: "px-3 pt-2",
    row: "align-top",
    stack: "max-md:px-3 max-md:py-2",
    stackAbove: "max-md:px-3 max-md:pt-2",
  },
}

// What a row holds besides its cells, where each row is a group of its own (a <tbody>).
export type RowGroup = {
  // The class of the group, such as the mark at the left edge of a changed row.
  className?: string
  ref?: RefCallback<HTMLElement>
  id?: string
  "aria-current"?: "true"
  "aria-busy"?: boolean
  // The lines under the row, in one cell as wide as the row, such as the words of a refusal. The
  // cells of the row then have no padding at the bottom, so the lines follow them closely.
  under?: ReactNode
  // Rows that the table draws itself after the row, with their own cells.
  after?: ReactNode
  // A class for a cell of the row, by the id of its column.
  cellClass?: (columnId: string) => string | undefined
}

type DataTableProps<TFeatures extends TableFeatures, TData extends RowData> = {
  table: Pick<Table<TFeatures, TData>, "getHeaderGroups" | "getRowModel">
  // The name of the table for a screen reader.
  label: string
  phone: PhoneLayout
  columns: Readonly<Record<string, ColumnClass>>
  size?: TableSize
  // The class of the box around the table. An empty class draws no line.
  box?: string
  boxRef?: Ref<HTMLDivElement>
  tableClass?: string
  // The class of the header row group, such as a sticky header.
  headClass?: string
  // The class of the header row, such as a grid on a phone.
  headRowClass?: string
  // The id of the column whose cell names its row. That cell is a header of its row (<th
  // scope="row">), so a screen reader reads it with each other cell of the row.
  rowHeader?: string
  // False leaves the header row out, as a table of one cell per row on a phone does.
  withHead?: boolean
  // What a header cell shows in place of the header of its column, such as a button that sorts.
  heading?: (header: Header<TFeatures, TData>) => ReactNode
  // The order of a column that sorts the rows, for a screen reader.
  sortOf?: (columnId: string) => "ascending" | "descending" | undefined
  // The class of the <tr> of each row, or of one row, such as the ground of an error.
  rowClass?: string | ((row: Row<TFeatures, TData>) => string)
  // Makes each row a group of its own, with what the group holds besides the cells.
  group?: (row: Row<TFeatures, TData>) => RowGroup
  // The rows to draw, such as the rows near the view of a virtual table. All rows by default.
  rows?: readonly Row<TFeatures, TData>[]
  // Rows of the table's own before and after the rows, in their one group, such as a state line or
  // the spacers of a virtual table. A table of row groups (`group`) has none.
  top?: ReactNode
  bottom?: ReactNode
  // Whether a click on the row opens it: the click presses the OpenRow in one of its cells.
  opens?: (row: Row<TFeatures, TData>) => boolean
  // A click on a row. The keyboard reaches the row through a control in one of its cells.
  onRowClick?: (row: Row<TFeatures, TData>, event: MouseEvent<HTMLTableRowElement>) => void
}

// The shared table of the console. Each feature keeps its columns of TanStack Table, and this
// draws the header row, the rows and the layout of a phone.
// Each cell draws through FlexRender, so a cell stays mounted while its columns stay the same.
export function DataTable<TFeatures extends TableFeatures, TData extends RowData>({
  table,
  label,
  phone,
  columns,
  size = "row",
  box = "rounded-lg border",
  boxRef,
  tableClass,
  headClass,
  headRowClass,
  rowHeader,
  withHead = true,
  heading,
  sortOf,
  rowClass,
  group,
  rows,
  top,
  bottom,
  opens,
  onRowClick,
}: DataTableProps<TFeatures, TData>) {
  const stack = phone === "stack"
  const pad = SIZE[size]
  const shown = rows ?? table.getRowModel().rows
  const classOf = (row: Row<TFeatures, TData>) => (typeof rowClass === "function" ? rowClass(row) : rowClass)

  // The cells of one row. Where lines follow under the row, the cells have no padding at the bottom.
  const cells = (row: Row<TFeatures, TData>, under: boolean, extra?: RowGroup["cellClass"]) =>
    row.getAllCells().map((cell: Cell<TFeatures, TData>) => {
      const className = cn(
        under ? pad.above : pad.cell,
        stack && "max-md:block max-md:p-0",
        extra?.(cell.column.id),
        columns[cell.column.id]?.cell,
      )
      return cell.column.id === rowHeader ? (
        <th key={cell.id} scope="row" className={cn("text-left font-normal", className)}>
          <FlexRender cell={cell} />
        </th>
      ) : (
        <td key={cell.id} className={className}>
          <FlexRender cell={cell} />
        </td>
      )
    })

  // The row of the cells. On a phone, the stacked row has the padding that its cells drop.
  const line = (row: Row<TFeatures, TData>, under: boolean, className: string | undefined, children: ReactNode) => (
    <tr
      key={row.id}
      className={cn(
        stack && ["max-md:flex", under ? pad.stackAbove : pad.stack],
        pad.row,
        opens?.(row) && OPEN_ROW_CLASS,
        className,
      )}
      onClick={opens?.(row) ? pressRow : onRowClick ? (event) => onRowClick(row, event) : undefined}
    >
      {children}
    </tr>
  )

  return (
    <div ref={boxRef} className={box || undefined}>
      <table className={cn("w-full text-sm", stack && "max-md:block", tableClass)} aria-label={label}>
        {withHead ? (
          <thead className={cn("text-muted-foreground text-left", stack && "max-md:hidden", headClass)}>
            {table.getHeaderGroups().map((headerGroup) => (
              <tr key={headerGroup.id} className={cn(pad.headRow, "border-b", headRowClass)}>
                {headerGroup.headers.map((header) => (
                  <th
                    key={header.id}
                    scope="col"
                    aria-sort={sortOf?.(header.column.id)}
                    className={cn(pad.head, "font-normal", columns[header.column.id]?.head)}
                  >
                    {heading ? heading(header) : <FlexRender header={header} />}
                  </th>
                ))}
              </tr>
            ))}
          </thead>
        ) : null}
        {group ? (
          shown.map((row) => {
            const { under, after, cellClass, className, ...attributes } = group(row)
            const hasUnder = under !== undefined && under !== null && under !== false
            return (
              <tbody
                key={row.id}
                {...attributes}
                className={cn("border-b last:border-b-0", stack && "max-md:block", className)}
              >
                {line(row, hasUnder, cn("align-top", classOf(row)), cells(row, hasUnder, cellClass))}
                {hasUnder ? (
                  <tr className={stack ? "max-md:block" : undefined}>
                    <td colSpan={row.getAllCells().length} className={cn("px-3 pt-1 pb-2.5", stack && "max-md:block")}>
                      {under}
                    </td>
                  </tr>
                ) : null}
                {after}
              </tbody>
            )
          })
        ) : (
          <tbody className={stack ? "max-md:block" : undefined}>
            {top}
            {shown.map((row) => line(row, false, cn("border-b last:border-b-0", classOf(row)), cells(row, false)))}
            {bottom}
          </tbody>
        )}
      </table>
    </div>
  )
}
