import { useId } from "react"
import { useTranslation } from "react-i18next"

import { TextField } from "@/components/forms/text-field"
import { Field, FieldLabel } from "@/components/ui/field"
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select"
import { type PasswordProblem, rolePhrase } from "@/features/accounts/view"

type NewPasswordProps = {
  password: string
  again: string
  onPassword: (value: string) => void
  onAgain: (value: string) => void
  // The check of the console, under the field that it names.
  check: PasswordProblem | null
  // The words of the server for the new password, as they come.
  problem?: string | null
  // The i18next keys of the two labels and of the help of the first field.
  labels?: { password: string; again: string; help?: string }
}

const NEW_PASSWORD_LABELS = { password: "accounts.newPassword", again: "accounts.passwordAgain" }

// The new password and the new password again, of "New account", "Set
// password" and Your account. passwordProblem checks the pair, and its
// problem shows under the field that it names.
export function NewPasswordFields({
  password,
  again,
  onPassword,
  onAgain,
  check,
  problem = null,
  labels = NEW_PASSWORD_LABELS,
}: NewPasswordProps) {
  return (
    <>
      <TextField
        label={labels.password}
        help={labels.help}
        type="password"
        value={password}
        onChange={onPassword}
        autoComplete="new-password"
        required
        error={check?.field === "password" ? check.phrase : problem}
      />
      <TextField
        label={labels.again}
        type="password"
        value={again}
        onChange={onAgain}
        autoComplete="new-password"
        required
        error={check?.field === "again" ? check.phrase : null}
      />
    </>
  )
}

// The role of an account, as a select of the roles of roleChoices.
export function RoleField({
  value,
  choices,
  onChange,
}: {
  value: string
  choices: string[]
  onChange: (value: string) => void
}) {
  const { t } = useTranslation()
  const id = useId()
  return (
    <Field>
      <FieldLabel htmlFor={id}>{t("accounts.role")}</FieldLabel>
      <NativeSelect id={id} className="w-full" value={value} onChange={(event) => onChange(event.target.value)}>
        {choices.map((role) => {
          const word = rolePhrase(role)
          return (
            <NativeSelectOption key={role} value={role}>
              {t(word.key, word.values)}
            </NativeSelectOption>
          )
        })}
      </NativeSelect>
    </Field>
  )
}

// The busy state of a form in the form drawer. The part around the form
// holds it, so it outlives the form: the back gesture of a phone closes the
// drawer also during a send, and a form that opens again waits for the
// outcome. The form sets it.
export type Busy = { busy: boolean; setBusy: (busy: boolean) => void }
