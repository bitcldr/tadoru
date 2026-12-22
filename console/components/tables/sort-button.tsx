import { RiArrowDownLine, RiArrowUpDownLine, RiArrowUpLine } from "@remixicon/react"

type SortButtonProps = {
  label: string
  active: boolean
  order: "asc" | "desc"
  // The column is on the right, as numbers are.
  end?: boolean
  onClick: () => void
}

// The head of a column that sorts: a button that sorts by the column, or
// turns the order round when the column already sorts. The arrow shows the
// order of the column that sorts. The head of a column on the right puts its
// arrow first, so the words line up with the numbers.
export function SortButton({ label, active, order, end = false, onClick }: SortButtonProps) {
  const Arrow = !active ? RiArrowUpDownLine : order === "desc" ? RiArrowDownLine : RiArrowUpLine
  const arrow = <Arrow aria-hidden="true" className={`size-3.5 shrink-0 ${active ? "" : "opacity-40"}`} />
  return (
    <button
      type="button"
      onClick={onClick}
      className={`hover:text-foreground focus-visible:outline-ring -mx-1 inline-flex items-center gap-1 rounded-sm px-1 whitespace-nowrap focus-visible:outline-2 ${active ? "text-foreground" : ""}`}
    >
      {end ? arrow : null}
      {label}
      {end ? null : arrow}
    </button>
  )
}
