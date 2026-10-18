"use client"

import { useTranslation } from "react-i18next"

import { useApi } from "@/contexts/api"
import { readContract, SUPPORTED_CONTRACT } from "@/lib/api/contract"

// A line at the top of the page when the server sends another contract
// number than the console supports, or when the console cannot read the
// schema. It shows nothing on a match, or while the schema loads.
export function ContractLine() {
  const { t } = useTranslation()
  const api = useApi()
  const text = lineText(api, t)
  if (!text) return null

  return (
    <p role="status" className="border-ochre/40 bg-ochre/10 border-b px-4 py-2 text-sm">
      {text}
    </p>
  )
}

function lineText(api: ReturnType<typeof useApi>, t: ReturnType<typeof useTranslation>["t"]): string | null {
  if (api.kind === "loading") return null
  if (api.kind === "error") return t("contract.unreadable")
  const check = readContract(api.spec)
  if (check.match) return null
  if (check.server === undefined) return t("contract.missing", { supported: SUPPORTED_CONTRACT })
  return t("contract.mismatch", { supported: SUPPORTED_CONTRACT, actual: check.server })
}
