import { useTranslation } from "react-i18next"

import { Badge } from "@/components/ui/badge"
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip"
import { useInfo } from "@/hooks/use-info"
import { newerRelease } from "@/lib/update"
import { versionPhrase } from "@/lib/version"

// The version of the server, beside the name of the console at the top of the sidebar. It is fine
// print: a user looks for it only to report a problem. So its gray type (10 px) is smaller than the
// name, at the weight 400 of body text. A longer version ends in an ellipsis, and the title holds the
// whole text with the build. A failed read, an account that cannot view the node, or a server with no
// route, shows no version. The query reads again after a save of node.toml (afterChange of
// lib/api/keys.ts), after a rollback and on the poll of the overview. The folded rail hides it.
export function Version() {
  const { t } = useTranslation()
  const info = useInfo()
  if (!info.data) return null
  const phrase = versionPhrase(info.data)
  return (
    <span
      className="text-muted-foreground min-w-0 truncate text-[10px] font-normal tabular-nums"
      data-slot="version"
      title={t(phrase.key, phrase.values)}
    >
      {info.data.version}
    </span>
  )
}

// While the update check names a newer release, the badge "New" stands at the end of the line of the
// name. The name is a link to the overview and the badge is a link to the release, so the badge is
// beside that link and not in it. NAME_ROOM keeps its place free in the line of the name.
export const NAME_ROOM = "pr-9"

export function useNewerRelease() {
  const info = useInfo()
  return info.data ? newerRelease(info.data) : null
}

// The link opens in a new tab, as every outside link of the console does. Its
// name for a screen reader starts with the word that shows, then says what the
// tooltip says. The badge is 16 px high, and its ::after makes the area that
// takes a click 24 px high.
export function ReleaseBadge({ latest, url }: { latest: string; url: string }) {
  const { t } = useTranslation()
  const text = t("shell.newerVersion", { latest })
  return (
    <Tooltip>
      <TooltipTrigger
        render={
          <Badge
            render={
              <a href={url} target="_blank" rel="noopener noreferrer">
                {t("shell.newBadge")}
                <span className="sr-only">{`: ${text} ${t("shell.newTab")}`}</span>
              </a>
            }
            className="absolute top-2.5 right-2 h-4 overflow-visible px-1.5 text-[10px] group-data-[collapsible=icon]:hidden after:absolute after:-inset-1"
          />
        }
      />
      <TooltipContent>{text}</TooltipContent>
    </Tooltip>
  )
}
