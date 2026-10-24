"use client"

import { useSearchParams } from "next/navigation"

import { TAB_PARAMETER } from "@/lib/address-tab"

// The active tab of the page, from ?tab= in the address. parse turns the
// value, or null for no parameter, into a tab of the page. openTab of
// lib/address-tab.ts changes it. The caller needs a Suspense boundary,
// because the static export needs one around useSearchParams.
export function useAddressTab<T extends string>(parse: (value: string | null) => T): T {
  return parse(useSearchParams().get(TAB_PARAMETER))
}
