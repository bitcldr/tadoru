"use client"

import { useTranslation } from "react-i18next"

import { Button } from "@/components/ui/button"
import { cn } from "@/lib/utils"

import "@/i18n"

import { atkinson, atkinsonMono } from "./fonts"
import "./globals.css"

// The root layout failed, so this page renders its own document. It has no theme provider, so it
// shows the light theme. Replaces the default page of Next.js, which has inline styles that the
// content security policy blocks (ADR-017).
export default function GlobalError({ retry }: { error: unknown; retry: () => void }) {
  const { t } = useTranslation()
  return (
    <html lang="en" className={cn(atkinson.variable, atkinsonMono.variable)}>
      <body>
        <title>{t("app.name")}</title>
        <main role="alert" className="mx-auto flex min-h-svh max-w-prose flex-col justify-center gap-3 px-4">
          <h1 className="text-2xl font-semibold">{t("crash.title")}</h1>
          <p className="text-muted-foreground">{t("crash.description")}</p>
          <Button variant="outline" className="self-start" onClick={retry}>
            {t("feedback.tryAgain")}
          </Button>
        </main>
      </body>
    </html>
  )
}
