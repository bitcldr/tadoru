import { RiErrorWarningLine } from "@remixicon/react"
import { useQuery } from "@tanstack/react-query"
import { useSearch } from "@tanstack/react-router"
import { useMemo, useState } from "react"
import { useTranslation } from "react-i18next"

import { Empty, Failure, Loading, StaleProblem } from "@/components/feedback/states"
import { CopyArea } from "@/components/forms/copy-area"
import { HelpTip } from "@/components/forms/help-tip"
import { NavLink } from "@/components/nav/link"
import { Page, PageHeader } from "@/components/shell/page-header"
import { Button } from "@/components/ui/button"
import { Field, FieldDescription, FieldLabel } from "@/components/ui/field"
import { useApi } from "@/contexts/api"
import { CONTROL, LABEL, ROW, Setting, TEXT } from "@/features/settings/field"
import { settingStep } from "@/features/settings/find"
import { Section } from "@/features/settings/section"
import { changesDefault, hasProvider, secretWords } from "@/features/settings/sign-in-view"
import { useFind } from "@/features/settings/use-find"
import { signInSettingsQuery, type SignInSettings } from "@/lib/api/sign-in-settings"
import { fieldsOf, SECTIONS } from "@/lib/drafts/fields"
import { NO_RULES, rulesOf, withRules } from "@/lib/drafts/rules"
import { flatten, inputOf } from "@/lib/drafts/values"
import { cn } from "@/lib/utils"

const TAB = "provider"
const CALLBACK_ID = "sign-in-callback"

// The settings of the login at a provider, for an administrator. The page only reads them: a change needs the
// password of the person, and the form of the settings sends none.
export function SignInPage() {
  const { t } = useTranslation()
  const { data, error, isFetching: reading, refetch } = useQuery(signInSettingsQuery())
  const readAgain = () => void refetch()
  // The account is no administrator now. The read took the older settings out of the cache.
  const closed = error?.status === 403
  return (
    <Page>
      <PageHeader
        title={t("nav.signIn")}
        about={t("signIn.intro")}
        facts={
          <>
            {t("settings.fileLabel")} <span className="font-mono">sign-in.toml</span>
          </>
        }
        actions={
          <Button variant="outline" size="sm" disabled={reading} onClick={readAgain}>
            {t("settings.readAgain")}
          </Button>
        }
      />
      {closed ? (
        <Empty title={t("accounts.adminOnly")} />
      ) : data === undefined ? (
        error && !reading ? (
          <Failure problem={error} onRetry={readAgain} busy={reading} />
        ) : (
          <Loading rows={8} className="h-16 max-w-3xl" />
        )
      ) : (
        <div className="@container flex min-w-0 flex-col gap-6">
          <StaleProblem problem={error} />
          <p className="text-muted-foreground max-w-prose text-sm">{t("signIn.readOnly")}</p>
          <div className="flex flex-col gap-10">
            <Callback address={data.callback ?? null} />
            <Provider settings={data.settings} secret={data.client_secret} />
          </div>
        </div>
      )}
    </Page>
  )
}

// The address that the administrator gives the provider, so it stands above the settings, also where no
// provider is set yet. The server alone builds it: this page never does.
function Callback({ address }: { address: string | null }) {
  const { t } = useTranslation()
  return (
    <Section id="callback" title={t("signIn.callback.title")}>
      <div className="flex max-w-3xl flex-col gap-2">
        {address === null ? (
          <p className="text-sm">
            {t("signIn.callback.notSet")}{" "}
            <NavLink
              to="/settings/node/"
              search={{ tab: "diskAndApi", setting: "console_url" }}
              className="underline underline-offset-4"
            >
              {t("settingsFields.node.console_url.label")}
            </NavLink>
          </p>
        ) : (
          <>
            <CopyArea
              id={CALLBACK_ID}
              label={t("signIn.callback.label")}
              text={address}
              describedBy={`${CALLBACK_ID}-help`}
            />
            <p id={`${CALLBACK_ID}-help`} className="text-muted-foreground max-w-prose text-sm">
              {t("signIn.callback.help")}
            </p>
          </>
        )}
      </div>
    </Section>
  )
}

// The settings of the provider, each as text. The state of the client secret follows the way in which the
// server shows it.
function Provider({ settings, secret }: { settings: SignInSettings["settings"]; secret: string }) {
  const { t } = useTranslation()
  const api = useApi()
  const flat = useMemo(() => flatten(settings), [settings])
  // The limits and the closed words of the server. Without them, each row still shows its value.
  const fields = useMemo(() => {
    const rules = api.kind === "ready" ? rulesOf(api.spec, "signIn") : NO_RULES
    return fieldsOf("signIn").map((field) => withRules(field, rules))
  }, [api])
  const named = useSearch({ strict: false, select: ({ setting }) => setting !== undefined && isShown(setting) })
  // useFind takes the setting out of the address, and its row stays.
  const [asked, setAsked] = useState(named)
  if (named && !asked) setAsked(true)
  useFind("signIn", TAB)
  const none = !hasProvider(flat)
  const empty = <Empty title={t("signIn.none")} description={t("signIn.noneHelp")} />
  // With no provider, the rows say nothing new. They show where the address names one, or where the file or the
  // server holds something. Without the document of the server, the defaults are not known.
  const rows = !none || asked || secret !== "absent" || api.kind === "error" || changesDefault(fields, flat)
  if (!rows) return empty
  return (
    <div className="flex flex-col gap-10">
      {none ? empty : null}
      {SECTIONS.signIn.map((section) => (
        <Section key={section} id={section} title={t(`settingsSections.signIn.${section}`)}>
          {fields
            .filter((field) => field.section === section)
            .map((field) => (
              <Setting
                key={field.key}
                field={field}
                value={flat[field.key]}
                input={inputOf(field, flat[field.key])}
                changed={false}
                error={undefined}
                writer={false}
                fileNames
                onInput={ignore}
              />
            ))}
          {section === "provider" ? <SecretState state={secret} /> : null}
        </Section>
      ))}
    </div>
  )
}

const isShown = (key: string) => settingStep("signIn", key, TAB).kind === "show"

// No field of this page has an input.
const ignore = () => undefined

// The row of the client secret, with a word for its state and no value.
function SecretState({ state }: { state: string }) {
  const { t } = useTranslation()
  const label = t("signIn.secret.label")
  const words = secretWords(state)
  return (
    <Field aria-labelledby="sign-in-secret-label" className={cn(ROW, "border-l-transparent")}>
      <div className={LABEL}>
        <FieldLabel id="sign-in-secret-label">{label}</FieldLabel>
        <HelpTip label={label} help={t("signIn.secret.help")} about={t("settings.about", { label })} />
      </div>
      <div className={CONTROL}>
        {words === null ? (
          <p className="font-mono text-sm break-all">{state}</p>
        ) : words.wrong ? (
          <p className="text-crimson flex items-start gap-1.5 text-sm">
            <RiErrorWarningLine aria-hidden className="mt-0.5 size-4 shrink-0" />
            {t(words.key)}
          </p>
        ) : (
          <p className={cn("text-sm", state === "absent" && "text-muted-foreground")}>{t(words.key)}</p>
        )}
      </div>
      <div className={TEXT}>
        <FieldDescription>{t("signIn.secret.short")}</FieldDescription>
      </div>
    </Field>
  )
}
