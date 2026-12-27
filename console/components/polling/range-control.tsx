import { NavLink } from "@/components/nav/link"
import { buttonVariants } from "@/components/ui/button"
import type { auditHref } from "@/lib/audit-filters"
import type { overviewHref } from "@/lib/polling/overview-range"
import type { logHref } from "@/lib/polling/log-filters"
import type { serverLogHref } from "@/lib/polling/server-log-filters"

// The link target of a range: the overview, the query log, the server log or the audit.
type RangeTarget =
  | ReturnType<typeof overviewHref>
  | ReturnType<typeof logHref>
  | ReturnType<typeof serverLogHref>
  | ReturnType<typeof auditHref>

type RangeControlProps<Range extends string> = {
  // The name of the group, for a screen reader.
  label: string
  ranges: readonly Range[]
  current: Range
  // The link target that opens each range, and the words of its button.
  target: (range: Range) => RangeTarget
  text: (range: Range) => string
}

// The time range of a list or a page that polls: one link per range, in the query
// string. The current range is marked for the eye and for a screen reader.
// The page keeps its place, because only the query string changes.
export function RangeControl<Range extends string>({ label, ranges, current, target, text }: RangeControlProps<Range>) {
  return (
    <div role="group" aria-label={label} className="flex flex-wrap gap-1">
      {ranges.map((range) => (
        <NavLink
          key={range}
          {...target(range)}
          resetScroll={false}
          aria-current={range === current ? "true" : undefined}
          className={buttonVariants({ variant: range === current ? "secondary" : "ghost", size: "sm" })}
        >
          {text(range)}
        </NavLink>
      ))}
    </div>
  )
}
