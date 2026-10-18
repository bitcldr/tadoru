"use client"

import { useTranslation } from "react-i18next"

import { Empty } from "@/components/feedback/states"

type EmptyPageProps = {
  // The i18next key of the page title, such as "nav.queries".
  title: string
  // The i18next key of the text that says what goes on the page.
  description?: string
  // Replaces the default title of the empty state, such as for a page that
  // the role cannot see.
  emptyTitle?: string
}

// A page of the map that has no content yet. It shows its title and an
// empty state that says what goes there. It offers no action, because the
// action does not exist yet (ADR-007).
export function EmptyPage({ title, description, emptyTitle = "emptyPage.title" }: EmptyPageProps) {
  const { t } = useTranslation()
  return (
    <div className="flex flex-col gap-6 px-4 py-8 md:px-8">
      <h1 className="text-2xl font-semibold">{t(title)}</h1>
      <Empty title={t(emptyTitle)} description={description ? t(description) : undefined} />
    </div>
  )
}
