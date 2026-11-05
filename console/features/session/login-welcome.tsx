import { useId } from "react"
import { Trans, useTranslation } from "react-i18next"

import { PAGE_ICONS } from "@/components/nav/page-icons"
import { LogoMark } from "@/components/shell/logo"
import { GridPattern } from "@/features/session/grid-pattern"
import type { PagePath } from "@/lib/navigation"
import { cn } from "@/lib/utils"

// The three tasks of the console, each with the icon of its page in the
// sidebar, so the user meets the same icon after login.
const TASKS: readonly { title: string; description: string; page: PagePath }[] = [
  { title: "login.queryActivity", description: "login.queryActivityDescription", page: "/queries/" },
  { title: "login.blockingRules", description: "login.blockingRulesDescription", page: "/rules/" },
  { title: "login.dnsZones", description: "login.dnsZonesDescription", page: "/zones/" },
]

// The solid color of the panel: muted at one half over the background, as
// one opaque color. The panel and each block of text take it, so a block
// hides the grid behind it with hard edges and no seam.
const SURFACE = "bg-[color-mix(in_oklab,var(--muted)_50%,var(--background))]"

// A block of text on the solid color. The negative margin keeps the text
// where it was, and the padding keeps the lines of the grid off the words.
const BLOCK = cn(SURFACE, "-m-3 w-fit p-3")

// An introduction to the tasks that the console supports. The page puts it
// after the form in the code, so a screen reader meets the login first, and
// shows it on the left with the order of the grid. A quiet grid of lines
// covers the panel, and each block of text sits on a solid area over it.
export function LoginWelcome({ className }: { className?: string }) {
  const { t } = useTranslation()
  const headingId = useId()
  return (
    <section
      aria-labelledby={headingId}
      className={cn(
        SURFACE,
        "relative isolate hidden flex-col justify-between gap-8 overflow-hidden border-r px-10 py-10 lg:flex xl:px-14",
        className,
      )}
    >
      <GridPattern />
      <div className={cn(BLOCK, "flex items-center gap-2.5")}>
        <LogoMark className="size-9" />
        <span className="text-xl">{t("app.name")}</span>
      </div>
      <div className={cn(BLOCK, "flex max-w-md flex-col gap-4")}>
        <h2 id={headingId} className="text-xl font-semibold tracking-tight">
          {t("login.welcomeTitle")}
        </h2>
        <p className="text-muted-foreground text-base leading-relaxed">{t("login.welcomeDescription")}</p>
        <dl className="mt-2 flex flex-col gap-4 text-base">
          {TASKS.map(({ title, description, page }) => {
            const Icon = PAGE_ICONS[page]
            return (
              <div key={title} className="flex flex-col gap-0.5">
                <dt className="flex items-center gap-2.5 font-semibold">
                  <Icon aria-hidden="true" className="text-muted-foreground size-5 shrink-0" />
                  {t(title)}
                </dt>
                <dd className="text-muted-foreground pl-7.5 leading-relaxed">{t(description)}</dd>
              </div>
            )
          })}
        </dl>
      </div>
      <p className={cn(BLOCK, "text-muted-foreground text-sm")}>
        <Trans i18nKey="app.tagline" components={{ ja: <span lang="ja" /> }} />
      </p>
    </section>
  )
}
