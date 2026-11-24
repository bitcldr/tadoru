import { useTranslation } from "react-i18next"

import { associationData, type Digest, isPem, withMade } from "@/features/zones/records/certificate"
import {
  type FieldsProps,
  type FormOf,
  HexInput,
  RecordSelect,
  useFieldError,
} from "@/features/zones/records/fields/parts"
import { type RecordForm, TLSA_MATCHING, TLSA_SELECTORS, TLSA_USAGES } from "@/features/zones/records/record-forms"
import { textOf } from "@/lib/phrase"

type TlsaFieldsProps = FieldsProps<FormOf<"TLSA">> & {
  onLater: (update: (form: RecordForm) => RecordForm | null) => void
}

// The fields of TLSA: the certificate usage, the selector and the matching
// type, each a choice box of its registry, and the certificate data in hex or
// PEM. The console makes the data of PEM text in the browser, and shows it
// under the field.
export function TlsaFields({ form, errors, onChange, onLater }: TlsaFieldsProps) {
  const { t } = useTranslation()
  const error = useFieldError(errors)
  // A new text, selector or matching type makes the data of PEM text again.
  // The result comes later, and the form takes it only while the field
  // still has the inputs that made it.
  const change = (next: FormOf<"TLSA">) => {
    if (!isPem(next.association)) {
      onChange({ ...next, made: null })
      return
    }
    onChange({ ...next, made: { kind: "waiting" } })
    // Over plain HTTP, the browser gives no `crypto.subtle`.
    const digest = globalThis.crypto.subtle as Digest | undefined
    void associationData(next.association, next.selector, next.matching, digest).then((made) =>
      onLater((current) => (current.type === "TLSA" ? withMade(current, next, made) : null)),
    )
  }
  const associationError = error("association")
  const made = form.made
  return (
    <>
      <RecordSelect
        field="form.usage"
        label={t("zones.fields.usage")}
        choices={TLSA_USAGES}
        value={form.usage}
        onChange={(usage) => onChange({ ...form, usage })}
        error={null}
      />
      <RecordSelect
        field="form.selector"
        label={t("zones.fields.selector")}
        choices={TLSA_SELECTORS}
        value={form.selector}
        onChange={(selector) => change({ ...form, selector })}
        error={null}
      />
      <RecordSelect
        field="form.matching"
        label={t("zones.fields.matching")}
        choices={TLSA_MATCHING}
        value={form.matching}
        onChange={(matching) => change({ ...form, matching })}
        error={null}
      />
      <HexInput
        field="form.association"
        label={t("zones.fields.association")}
        help={t("zones.fields.associationHelp")}
        value={form.association}
        onChange={(association) => change({ ...form, association })}
        error={associationError}
        status={
          made?.kind === "data" ? (
            <p className="text-muted-foreground">{t("zones.fields.made", { bytes: made.hex.length / 2 })}</p>
          ) : made?.kind === "problem" && associationError === null ? (
            // After "Add to changes", the problem is the error of the field.
            <p className="text-destructive">{textOf(made.phrase, t)}</p>
          ) : null
        }
        result={made?.kind === "data" ? <p className="font-mono text-sm wrap-anywhere">{made.hex}</p> : null}
      />
    </>
  )
}
