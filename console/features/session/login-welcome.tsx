import { Trans, useTranslation } from "react-i18next"

import { LogoMark } from "@/components/shell/logo"

// An introduction to the tasks that the console supports.
export function LoginWelcome() {
  const { t } = useTranslation()
  return (
    <section className="bg-muted/50 hidden flex-col justify-between gap-12 border-r px-10 py-10 lg:flex xl:px-14 xl:py-12">
      <div className="flex items-center gap-2.5">
        <LogoMark className="size-9" />
        <span className="text-xl">{t("app.name")}</span>
      </div>
      <div className="flex flex-col gap-7 py-8">
        <h2 className="max-w-80 text-5xl leading-[1.08] font-semibold tracking-tight xl:text-[3.5rem]">
          {t("login.welcomeTitle")}
        </h2>
        <p className="text-muted-foreground max-w-sm text-base leading-relaxed">{t("login.welcomeDescription")}</p>
        <dl className="mt-2 flex max-w-sm flex-col gap-5 text-base">
          <div className="flex flex-col gap-1">
            <dt>{t("login.queryActivity")}</dt>
            <dd className="text-muted-foreground leading-relaxed">{t("login.queryActivityDescription")}</dd>
          </div>
          <div className="flex flex-col gap-1">
            <dt>{t("login.blockingRules")}</dt>
            <dd className="text-muted-foreground leading-relaxed">{t("login.blockingRulesDescription")}</dd>
          </div>
          <div className="flex flex-col gap-1">
            <dt>{t("login.dnsZones")}</dt>
            <dd className="text-muted-foreground leading-relaxed">{t("login.dnsZonesDescription")}</dd>
          </div>
        </dl>
      </div>
      <p className="text-muted-foreground text-sm">
        <Trans i18nKey="app.tagline" components={{ ja: <span lang="ja" /> }} />
      </p>
    </section>
  )
}
