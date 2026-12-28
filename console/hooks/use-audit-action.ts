import { useNavigate } from "@tanstack/react-router"
import { useTranslation } from "react-i18next"

import { useCan } from "@/hooks/use-can"
import { revisionHref } from "@/lib/drafts/form"
import type { ToastAction } from "@/lib/feedback/toast"

// "Show in Audit" of the toast after a save, which opens the row of the revision. An account that
// cannot open Audit gets a toast with no button. The page of a zone holds changes that are not saved,
// so the leave guard asks before the move.
export function useAuditAction(): (revision: number) => ToastAction | undefined {
  const { t } = useTranslation()
  const navigate = useNavigate()
  const opens = useCan("history", "view")
  return (revision) =>
    opens ? { label: t("settings.showInAudit"), onClick: () => void navigate(revisionHref(revision)) } : undefined
}
