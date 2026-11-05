import { Trans, useTranslation } from "react-i18next"

import { LogoMark } from "@/components/shell/logo"

// An introduction to the console. The path is an illustration, never live server data.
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
        <QueryPath />
      </div>
      <p className="text-muted-foreground text-sm">
        <Trans i18nKey="app.tagline" components={{ ja: <span lang="ja" /> }} />
      </p>
    </section>
  )
}

function QueryPath() {
  const { t } = useTranslation()
  return (
    <figure className="mt-4">
      <svg viewBox="0 0 440 164" fill="none" aria-hidden="true" className="w-full overflow-visible">
        <path
          d="M28 100H100Q120 100 120 80V40Q120 20 140 20H280Q300 20 300 40V80Q300 100 320 100H412"
          className="stroke-foreground/50"
          strokeWidth="1.5"
        />
        <path d="M0 100H20M420 100H440" className="stroke-border" strokeWidth="1.5" />
        {[28, 412].map((x) => (
          <circle key={x} cx={x} cy="100" r="7" className="fill-background stroke-foreground" strokeWidth="1.5" />
        ))}
        <circle cx="220" cy="20" r="7" className="fill-background stroke-foreground" strokeWidth="1.5" />
        <circle cx="220" cy="20" r="2.5" className="fill-foreground" />
        <g className="fill-muted-foreground text-sm">
          <text x="28" y="142" textAnchor="start">
            {t("login.pathDevice")}
          </text>
          <text x="220" y="62" textAnchor="middle">
            {t("login.pathPolicy")}
          </text>
          <text x="412" y="142" textAnchor="end">
            {t("login.pathAnswer")}
          </text>
        </g>
      </svg>
      <figcaption className="sr-only">{t("login.pathDescription")}</figcaption>
    </figure>
  )
}
