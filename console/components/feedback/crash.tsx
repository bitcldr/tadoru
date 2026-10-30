"use client"

import { useTranslation } from "react-i18next"

import { Button } from "@/components/ui/button"

// The page that says the console failed, with a button that tries again.
// Alone, it fills the window. In the frame of the dashboard, it sits where
// the page was, below the top bar, and the frame already holds the <main>.
export function CrashMessage({ retry, framed = false }: { retry: () => void; framed?: boolean }) {
  const { t } = useTranslation()
  const body = (
    <>
      <h1 className="text-2xl font-semibold">{t("crash.title")}</h1>
      <p className="text-muted-foreground">{t("crash.description")}</p>
      <Button variant="outline" className="self-start" onClick={retry}>
        {t("feedback.tryAgain")}
      </Button>
    </>
  )
  if (framed) {
    return (
      <div role="alert" className="flex max-w-prose flex-col gap-3 px-4 py-8 md:px-8">
        {body}
      </div>
    )
  }
  return (
    <main role="alert" className="mx-auto flex min-h-svh max-w-prose flex-col justify-center gap-3 px-4">
      {body}
    </main>
  )
}
