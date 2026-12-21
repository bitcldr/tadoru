import { useQuery } from "@tanstack/react-query"
import { RiExternalLinkLine } from "@remixicon/react"
import { useEffect } from "react"
import { useTranslation } from "react-i18next"

import { infoQuery } from "@/lib/api/info"
import { info } from "@/lib/feedback/toast"
import { markShown, wasShown } from "@/lib/release-seen"
import { newerRelease } from "@/lib/update"

// The toast stays longer than the 4 seconds of Sonner, so a user can reach its link. A pointer
// that rests on the list of toasts, the keys Alt+T and a hidden page pause it. The popup of the
// status icon and the badge beside the version are the lasting path to the link.
export const RELEASE_TOAST_MS = 10_000

// A toast that names a newer release of Tadoru once for each release in this tab, with the link to
// its release notes. It draws nothing itself. The frame mounts it with the top bar, inside a
// session, because GET /api/info is not open. It reads the same query as the name of the node and
// the version line, so it adds no read. A failed check that keeps a newer release gives the toast
// too. The sidebar line and the popup still name a release whose toast this tab showed.
export function ReleaseToast() {
  const { t } = useTranslation()
  const answer = useQuery(infoQuery()).data
  const release = answer ? newerRelease(answer) : null
  const latest = release?.latest ?? null
  const url = release?.url ?? null
  const prerelease = release?.prerelease ?? false

  useEffect(() => {
    if (latest === null || url === null || wasShown(latest)) return
    markShown(latest)
    // The link opens in a new tab, as every outside link of the console does, so the page and its
    // unsaved changes stay.
    const link = (
      <a
        href={url}
        target="_blank"
        rel="noopener noreferrer"
        className="flex w-fit items-center gap-1 underline underline-offset-4"
      >
        {t("update.notes", { latest })}
        <span className="sr-only">{` ${t("shell.newTab")}`}</span>
        <RiExternalLinkLine aria-hidden="true" className="size-4" />
      </a>
    )
    info(t(prerelease ? "update.toastPre" : "update.toast", { latest }), link, RELEASE_TOAST_MS)
  }, [latest, url, prerelease, t])

  return null
}
