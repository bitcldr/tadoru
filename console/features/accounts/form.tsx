import { useId } from "react"
import { useTranslation } from "react-i18next"

import { ChoiceBox } from "@/components/forms/choice-box"
import { TextField } from "@/components/forms/text-field"
import { Field, FieldDescription, FieldLabel } from "@/components/ui/field"
import type { CodeState } from "@/features/accounts/use-code"
import type { OwnProofState } from "@/features/accounts/use-own-proof"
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

// "Your password" and "Code": what the server asks the user for again before a change that outlives the
// session. "Code" shows for an account with a second factor. `help` is the i18next key of the help of the
// password.
export function OwnProof({ own, help }: { own: OwnProofState; help: string }) {
  return (
    <>
      <TextField
        label="accounts.ownPassword"
        help={help}
        type="password"
        value={own.password}
        onChange={own.setPassword}
        autoComplete="current-password"
        required
        error={own.error}
        inputRef={own.inputRef}
      />
      <CodeField code={own.code} />
    </>
  )
}

// "Code", the code of the second factor beside a password of the user, where the form needs one.
export function CodeField({ code }: { code: CodeState }) {
  if (!code.asks) return null
  return (
    <TextField
      label="code.label"
      help={code.help}
      value={code.value}
      onChange={code.setValue}
      autoComplete="one-time-code"
      required
      error={code.error}
      inputRef={code.inputRef}
    />
  )
}

// The role of an account or of a group, as a choice box. `help` is the i18next key of its help.
export function RoleField({
  value,
  choices,
  onChange,
  help,
}: {
  value: string
  choices: string[]
  onChange: (value: string) => void
  help?: string
}) {
  const { t } = useTranslation()
  const id = useId()
  return (
    <Field>
      <FieldLabel htmlFor={id}>{t("accounts.role")}</FieldLabel>
      <ChoiceBox
        id={id}
        className="w-full"
        value={value}
        choices={choices.map((role) => {
          const word = rolePhrase(role)
          return { value: role, label: t(word.key, word.values) }
        })}
        onValueChange={onChange}
        aria-describedby={help === undefined ? undefined : `${id}-help`}
      />
      {help === undefined ? null : <FieldDescription id={`${id}-help`}>{t(help)}</FieldDescription>}
    </Field>
  )
}

// The busy state of a form in the form drawer. The part around the form
// holds it, so it outlives the form: the back gesture of a phone closes the
// drawer also during a send, and a form that opens again waits for the
// outcome. The form sets it.
export type Busy = { busy: boolean; setBusy: (busy: boolean) => void }
