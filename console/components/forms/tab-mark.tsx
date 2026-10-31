"use client"

import { RiErrorWarningFill, RiPencilFill, RiQuestionFill, type RemixiconComponentType } from "@remixicon/react"
import { useTranslation } from "react-i18next"

import type { TabMark } from "@/lib/settings/tabs"

const MARKS: Record<TabMark, { icon: RemixiconComponentType; color: string }> = {
  error: { icon: RiErrorWarningFill, color: "text-crimson" },
  conflict: { icon: RiQuestionFill, color: "text-ochre" },
  changed: { icon: RiPencilFill, color: "text-primary" },
}

// The mark of a tab: an icon in its color, with its words for a screen
// reader. A color alone fails a reader who cannot see it (ADR-024.5).
export function TabMarkIcon({ mark }: { mark: TabMark | undefined }) {
  const { t } = useTranslation()
  if (mark === undefined) return null
  const { icon: Icon, color } = MARKS[mark]
  return <Icon role="img" aria-label={t(`settings.tabMark.${mark}`)} className={`size-3.5 ${color}`} />
}
