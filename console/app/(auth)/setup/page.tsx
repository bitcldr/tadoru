"use client"

import { SetupPage } from "@/components/session/setup-page"

// A client component, as before the page moved to components/, so the export keeps the same inline
// scripts and the policy the same hashes. The router of the single-page app replaces it.
export default function SetupRoute() {
  return <SetupPage />
}
