import type { ReactNode, Ref } from "react"

import { cn } from "@/lib/utils"

// The frame of every page of the dashboard: its margins, and the space between its parts.
export function Page({ className, children }: { className?: string; children: ReactNode }) {
  return <div className={cn("flex flex-col gap-6 px-4 py-8 md:px-8", className)}>{children}</div>
}

type PageHeaderProps = {
  title: string
  // The title is a name, such as the name of a zone.
  mono?: boolean
  // The title, where a page moves the focus to it. It then takes the focus from the page alone.
  titleRef?: Ref<HTMLHeadingElement>
  // What stands beside the title, such as the state of the server.
  mark?: ReactNode
  // The gray line under the title: what the page shows, or how much it holds.
  about: ReactNode
  // The actions of the whole page. The secondary ones come first, and the main one comes last.
  actions?: ReactNode
}

// The header of every page: the title, a gray line under it, and the actions at the right. On a narrow
// screen, the actions go under the line.
export function PageHeader({ title, mono = false, titleRef, mark, about, actions }: PageHeaderProps) {
  // A text is one paragraph. Any other line brings its own.
  const Line = typeof about === "string" ? "p" : "div"
  const heading = (
    <h1
      ref={titleRef}
      tabIndex={titleRef === undefined ? undefined : -1}
      data-mono={mono || undefined}
      className="text-2xl font-semibold outline-none data-mono:font-mono data-mono:break-all"
    >
      {title}
    </h1>
  )
  return (
    <header className="flex flex-wrap items-start justify-between gap-3">
      <div className="flex min-w-0 flex-col gap-1">
        {mark === undefined ? (
          heading
        ) : (
          <div className="flex items-center gap-2">
            {heading}
            {mark}
          </div>
        )}
        {about ? <Line className="text-muted-foreground max-w-prose text-sm tabular-nums">{about}</Line> : null}
      </div>
      {actions ? <div className="flex flex-wrap gap-2">{actions}</div> : null}
    </header>
  )
}
