"use client"

import { DashboardFrame } from "@/components/shell/dashboard-frame"

// A client component, as before the frame moved to components/, so the export keeps the same
// inline scripts and the policy the same hashes. The router of the single-page app replaces it.
export default function DashboardLayout({ children }: Readonly<{ children: React.ReactNode }>) {
  return <DashboardFrame>{children}</DashboardFrame>
}
