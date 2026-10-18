"use client"

import { useTranslation } from "react-i18next"

import { Button } from "@/components/ui/button"

// A page failed, but the root layout still stands, so the theme and the strings work. Replaces the
// default page of Next.js, which has inline styles that the content security policy blocks
// (ADR-017).
export default function ErrorPage({ retry }: { error: unknown; retry: () => void }) {
  const { t } = useTranslation()
  return (
    <main role="alert" className="mx-auto flex min-h-svh max-w-prose flex-col justify-center gap-3 px-4">
      <h1 className="text-2xl font-semibold">{t("crash.title")}</h1>
      <p className="text-muted-foreground">{t("crash.description")}</p>
      <Button variant="outline" className="self-start" onClick={retry}>
        {t("feedback.tryAgain")}
      </Button>
    </main>
  )
}
