"use client"

import { useTranslation } from "react-i18next"

import { CrashMessage } from "@/components/feedback/crash"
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
        <CrashMessage retry={retry} />
      </body>
    </html>
  )
}
