import { useId } from "react"

import { cn } from "@/lib/utils"

// A static grid of thin lines, like graph paper, behind the welcome panel.
// It follows Grid Pattern of shadcn.io
// (https://www.shadcn.io/background/grid-pattern): one SVG pattern of 40 px
// cells that fills the box. The registry item needs an account token, and
// its colors are props, so this copy is written here with classes only. The
// lines take the border token, so they follow the theme. The grid has no
// fade and no gradient: the text sits on solid areas over it, so no line
// crosses a word. Nothing moves, so nothing changes under
// prefers-reduced-motion. The grid is decoration, so a screen reader skips
// it and a click goes through it. The parent needs relative and isolate.
export function GridPattern({ className }: { className?: string }) {
  // The id of the pattern, with only the characters that url(#...) takes.
  const id = `grid-${useId().replace(/[^\w-]/g, "")}`
  return (
    <svg aria-hidden="true" className={cn("pointer-events-none absolute inset-0 -z-10 size-full", className)}>
      <defs>
        <pattern id={id} width={40} height={40} x={-1} y={-1} patternUnits="userSpaceOnUse">
          <path d="M.5 40V.5H40" fill="none" className="stroke-border" />
        </pattern>
      </defs>
      <rect width="100%" height="100%" fill={`url(#${id})`} />
    </svg>
  )
}
