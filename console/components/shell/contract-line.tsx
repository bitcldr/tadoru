"use client"

import { useTranslation } from "react-i18next"

import { useApi } from "@/contexts/api"
import { readContract } from "@/lib/api/contract"

// A line at the top of the page when the server sends another contract
// number than the console supports. It shows nothing on a match, while the
// schema loads, or when the schema cannot be read.
export function ContractLine() {
  const { t } = useTranslation()
  const api = useApi()
  if (api.kind !== "ready") return null

  const check = readContract(api.spec)
  if (check.match) return null

  const text =
    check.server === undefined
      ? t("contract.missing", { supported: check.supported })
      : t("contract.mismatch", { supported: check.supported, actual: check.server })

  return (
    <p role="status" className="border-ochre/40 bg-ochre/10 border-b px-4 py-2 text-sm">
      {text}
    </p>
  )
}
