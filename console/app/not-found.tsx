"use client"

import Link from "next/link"
import { useTranslation } from "react-i18next"

import { buttonVariants } from "@/components/ui/button"

// Replaces the default page of Next.js, which has inline styles that the content security policy
// blocks (ADR-017).
export default function NotFound() {
  const { t } = useTranslation()
  return (
    <main className="mx-auto flex min-h-svh max-w-prose flex-col justify-center gap-3 px-4">
      <h1 className="text-2xl font-semibold">{t("notFound.title")}</h1>
      <p className="text-muted-foreground">{t("notFound.description")}</p>
      <Link href="/" className={buttonVariants({ variant: "outline", className: "self-start" })}>
        {t("notFound.home")}
      </Link>
    </main>
  )
}
