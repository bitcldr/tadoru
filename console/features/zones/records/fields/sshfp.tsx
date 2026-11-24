import { useTranslation } from "react-i18next"

import {
  type FieldsProps,
  type FormOf,
  HexInput,
  RecordSelect,
  useFieldError,
} from "@/features/zones/records/fields/parts"
import { FINGERPRINT_TYPES, SSHFP_ALGORITHMS } from "@/features/zones/records/record-forms"

// The fields of SSHFP: the algorithm, the fingerprint type and the
// fingerprint in hex.
export function SshfpFields({ form, errors, onChange }: FieldsProps<FormOf<"SSHFP">>) {
  const { t } = useTranslation()
  const error = useFieldError(errors)
  return (
    <>
      <RecordSelect
        field="form.algorithm"
        label={t("zones.fields.algorithm")}
        choices={SSHFP_ALGORITHMS}
        value={form.algorithm}
        onChange={(algorithm) => onChange({ ...form, algorithm })}
        error={error("algorithm")}
      />
      <RecordSelect
        field="form.fingerprintType"
        label={t("zones.fields.fingerprintType")}
        choices={FINGERPRINT_TYPES}
        value={form.fingerprintType}
        onChange={(fingerprintType) => onChange({ ...form, fingerprintType })}
        error={null}
      />
      <HexInput
        field="form.fingerprint"
        label={t("zones.fields.fingerprint")}
        help={t("zones.fields.fingerprintHelp")}
        value={form.fingerprint}
        onChange={(fingerprint) => onChange({ ...form, fingerprint })}
        error={error("fingerprint")}
      />
    </>
  )
}
