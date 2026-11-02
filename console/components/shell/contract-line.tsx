import { useTranslation } from "react-i18next"

import { useApi } from "@/contexts/api"
import { contractMessage } from "@/lib/feedback/contract-message"
import { cn } from "@/lib/utils"

// A line at the top of the page when the server sends another contract
// number than the console supports, or when the console cannot read the
// schema. It shows nothing on a match, or while the schema loads. In the
// rounded panel of the dashboard, the frame gives it the round top corners.
export function ContractLine({ className }: { className?: string }) {
  const { t } = useTranslation()
  const text = contractMessage(useApi(), t)
  if (!text) return null

  return (
    <p role="status" className={cn("border-ochre/40 bg-ochre/10 border-b px-4 py-2 text-sm", className)}>
      {text}
    </p>
  )
}
