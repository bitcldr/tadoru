"use client"

import { useTranslation } from "react-i18next"

export default function LoginPage() {
  const { t } = useTranslation()
  return (
    <main className="mx-auto flex min-h-svh max-w-sm flex-col justify-center gap-2 px-4">
      <h1 className="text-2xl font-semibold">{t("login.title")}</h1>
      <p className="text-muted-foreground">{t("login.pending")}</p>
    </main>
  )
}
