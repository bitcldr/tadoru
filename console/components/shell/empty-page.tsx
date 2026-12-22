import { useTranslation } from "react-i18next"

import { Empty } from "@/components/feedback/states"
import { Page, PageHeader } from "@/components/shell/page-header"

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
// action does not exist yet.
export function EmptyPage({ title, description, emptyTitle = "emptyPage.title" }: EmptyPageProps) {
  const { t } = useTranslation()
  return (
    <Page>
      <PageHeader title={t(title)} about={null} />
      <Empty title={t(emptyTitle)} description={description ? t(description) : undefined} />
    </Page>
  )
}
