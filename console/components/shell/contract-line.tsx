"use client"

import { useTranslation } from "react-i18next"

import { useApi } from "@/contexts/api"
import { contractMessage } from "@/lib/feedback/contract-message"

// A line at the top of the page when the server sends another contract
// number than the console supports, or when the console cannot read the
// schema. It shows nothing on a match, or while the schema loads.
export function ContractLine() {
  const { t } = useTranslation()
  const text = contractMessage(useApi(), t)
  if (!text) return null

  return (
    <p role="status" className="border-ochre/40 bg-ochre/10 border-b px-4 py-2 text-sm">
      {text}
    </p>
  )
}
