"use client"

import { useTranslation } from "react-i18next"

export default function OverviewPage() {
  const { t } = useTranslation()
  return (
    <main className="px-4 py-8 md:px-8">
      <h1 className="text-2xl font-semibold">{t("dashboard.title")}</h1>
      <p className="text-muted-foreground mt-2 max-w-prose">{t("dashboard.pending")}</p>
    </main>
  )
}
