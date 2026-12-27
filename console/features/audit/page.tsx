import { useSearch } from "@tanstack/react-router"
import { useState } from "react"
import { useTranslation } from "react-i18next"

import { HelpTip } from "@/components/forms/help-tip"
import { Page, PageHeader } from "@/components/shell/page-header"
import { PageTab } from "@/components/shell/page-tab"
import { Tabs, TabsContent, TabsList } from "@/components/ui/tabs"
import { Everything } from "@/features/audit/everything"
import { Revisions } from "@/features/audit/revisions"
import { AUDIT_TABS, auditTab } from "@/features/audit/tabs"
import { useOpenTab } from "@/hooks/use-address-tab"

// The Audit page: who did what, when, from where and how it ended. The tab "Everything" lists it all, and
// "Revisions" lists the versions of the settings, with "Roll back to this". Each tab reads on open, and
// puts its "Read again" in the title row.
export function AuditPage() {
  const { t } = useTranslation()
  const active = auditTab(useSearch({ from: "/dashboard/settings/audit" }).tab ?? null)
  const openTab = useOpenTab()
  const [actions, setActions] = useState<HTMLDivElement | null>(null)
  return (
    <Page>
      <PageHeader
        title={t("audit.title")}
        mark={<HelpTip label={t("audit.title")} help={t("audit.help")} about={t("audit.about")} />}
        about={t("audit.intro")}
        actions={<div ref={setActions} className="contents" />}
      />
      <Tabs value={active} onValueChange={(value) => openTab(String(value))} className="gap-6">
        <TabsList aria-label={t("audit.tabs")}>
          {AUDIT_TABS.map((tab) => (
            <PageTab key={tab.id} value={tab.id}>
              {t(tab.label)}
            </PageTab>
          ))}
        </TabsList>
        <TabsContent value="everything">
          <Everything actions={actions} />
        </TabsContent>
        <TabsContent value="revisions">
          <Revisions actions={actions} />
        </TabsContent>
      </Tabs>
    </Page>
  )
}
