"use client"

import { useTranslation } from "react-i18next"

import { NavLink } from "@/components/nav/link"
import { buttonVariants } from "@/components/ui/button"

// The page for an address that the console does not have. The router draws it in place of its
// default page, with Tailwind classes and no inline style (ADR-017, ADR-045).
export function NotFoundPage() {
  const { t } = useTranslation()
  return (
    <main className="mx-auto flex min-h-svh max-w-prose flex-col justify-center gap-3 px-4">
      <h1 className="text-2xl font-semibold">{t("notFound.title")}</h1>
      <p className="text-muted-foreground">{t("notFound.description")}</p>
      <NavLink href="/" className={buttonVariants({ variant: "outline", className: "self-start" })}>
        {t("notFound.home")}
      </NavLink>
    </main>
  )
}
