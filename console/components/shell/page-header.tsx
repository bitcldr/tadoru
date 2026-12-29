import type { ReactNode, Ref } from "react"

import { cn } from "@/lib/utils"

// The frame of every page of the dashboard: its margins, and the space between its parts.
// A page with one long list can fit the window (`fit`): the frame is then as high as the window, and the
// list takes the room that is left and scrolls in its own box, so the page has one scroll bar. A phone
// and a low window have no room for that, and there the page scrolls too.
export function Page({ className, fit, children }: { className?: string; fit?: boolean; children: ReactNode }) {
  return (
    <div
      data-page={fit ? "fit" : undefined}
      className={cn("flex flex-col gap-6 px-4 py-8 md:px-8", fit && "fit:min-h-0 fit:flex-1", className)}
    >
      {children}
    </div>
  )
}

type PageHeaderProps = {
  title: string
  // The title is a name, such as the name of a zone.
  mono?: boolean
  // The title, where a page moves the focus to it. It then takes the focus from the page alone.
  titleRef?: Ref<HTMLHeadingElement>
  // What stands beside the title, such as the state of the server.
  mark?: ReactNode
  // What the page is for, in one or two sentences. It is a fixed text, so it stands there while the page
  // still loads. Only a page that the account cannot open has none.
  about: string | null
  // A short line under it with what the page holds now, such as its counts or the file it changes.
  facts?: ReactNode
  // The actions of the whole page. The secondary ones come first, and the main one comes last.
  actions?: ReactNode
}

// The header of every page: the title, what the page is for, a line of facts where the page has some, and
// the actions at the right. On a narrow screen, the actions go under the texts.
export function PageHeader({ title, mono = false, titleRef, mark, about, facts, actions }: PageHeaderProps) {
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
      {/* The texts wrap before the actions do, so the actions keep their place at the right on a wide screen. */}
      <div className="flex min-w-0 flex-1 basis-72 flex-col gap-1">
        {mark === undefined ? (
          heading
        ) : (
          <div className="flex items-center gap-2">
            {heading}
            {mark}
          </div>
        )}
        {about ? <p className="text-muted-foreground max-w-prose text-sm">{about}</p> : null}
        {facts ? <div className="max-w-prose text-sm tabular-nums">{facts}</div> : null}
      </div>
      {actions ? <div className="flex flex-wrap gap-2">{actions}</div> : null}
    </header>
  )
}
