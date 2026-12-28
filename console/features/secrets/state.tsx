import { useTranslation } from "react-i18next"

import { ageOf, type SecretRow, type SecretState } from "@/features/secrets/view"
import { textOf } from "@/lib/phrase"

const STATE_CLASS = {
  set: undefined,
  notSet: "text-muted-foreground",
  unreadable: "text-crimson",
  unknown: "text-ochre",
} satisfies Record<SecretState, string | undefined>

// The state of a secret and its age, the same in the table and in the detail.
export function StateWord({ state }: { state: SecretState }) {
  const { t } = useTranslation()
  return <span className={STATE_CLASS[state]}>{t(`secrets.stateWord.${state}`)}</span>
}

export function AgeText({ row, at }: { row: SecretRow; at: number }) {
  const { t, i18n } = useTranslation()
  const age = ageOf(row, at, i18n.language)
  return age === null ? null : <>{textOf(age, t)}</>
}
