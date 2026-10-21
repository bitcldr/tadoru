"use client"

import { useId } from "react"
import { useTranslation } from "react-i18next"

import { Field, FieldDescription, FieldError, FieldLabel } from "@/components/ui/field"
import { Input } from "@/components/ui/input"
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select"
import { type PasswordProblem, rolePhrase } from "@/lib/accounts/view"
import { type Phrase, textOf } from "@/lib/phrase"

type TextFieldProps = {
  // The i18next keys of the label and the help.
  label: string
  help?: string
  value: string
  onChange: (value: string) => void
  type?: "text" | "password"
  autoComplete: string
  required?: boolean
  // The problem of the field, under it: a check of the console, or the
  // words of the server as they come.
  error?: Phrase | string | null
  // For a dialog that moves the focus to the field after a refusal.
  inputRef?: React.Ref<HTMLInputElement>
}

// One field of an account dialog: the label, the input, the help and the
// problem of the field. The value lives in the state of the dialog only.
export function TextField({
  label,
  help,
  value,
  onChange,
  type = "text",
  autoComplete,
  required = false,
  error,
  inputRef,
}: TextFieldProps) {
  const { t } = useTranslation()
  const id = useId()
  const helpId = `${id}-help`
  const errorId = `${id}-error`
  const describedBy = [help ? helpId : "", error ? errorId : ""].filter(Boolean).join(" ")
  return (
    <Field data-invalid={error ? true : undefined}>
      <FieldLabel htmlFor={id}>{t(label)}</FieldLabel>
      <Input
        ref={inputRef}
        id={id}
        type={type}
        value={value}
        onChange={(event) => onChange(event.target.value)}
        autoComplete={autoComplete}
        required={required}
        spellCheck={false}
        aria-invalid={error ? true : undefined}
        aria-describedby={describedBy || undefined}
      />
      {help ? <FieldDescription id={helpId}>{t(help)}</FieldDescription> : null}
      {error ? <FieldError id={errorId}>{textOf(error, t)}</FieldError> : null}
    </Field>
  )
}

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

// The busy state of a dialog form. The dialog holds it, so it does not close
// while the request runs, and the form sets it.
export type Busy = { busy: boolean; setBusy: (busy: boolean) => void }
