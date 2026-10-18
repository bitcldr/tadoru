"use client"

import Link from "next/link"

import { buttonVariants } from "@/components/ui/button"

type RangeControlProps<Range extends string> = {
  // The name of the group, for a screen reader.
  label: string
  ranges: readonly Range[]
  current: Range
  // The address that opens each range, and the words of its button.
  href: (range: Range) => React.ComponentProps<typeof Link>["href"]
  text: (range: Range) => string
}

// The time range of a page that polls: one link per range, in the query
// string. The current range is marked for the eye and for a screen reader.
export function RangeControl<Range extends string>({ label, ranges, current, href, text }: RangeControlProps<Range>) {
  return (
    <div role="group" aria-label={label} className="flex flex-wrap gap-1">
      {ranges.map((range) => (
        <Link
          key={range}
          href={href(range)}
          aria-current={range === current ? "true" : undefined}
          className={buttonVariants({ variant: range === current ? "secondary" : "ghost", size: "sm" })}
        >
          {text(range)}
        </Link>
      ))}
    </div>
  )
}
