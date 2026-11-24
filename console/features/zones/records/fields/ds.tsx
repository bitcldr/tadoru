import { useTranslation } from "react-i18next"

import {
  type FieldsProps,
  type FormOf,
  HexInput,
  RecordInput,
  RecordSelect,
  useFieldError,
} from "@/features/zones/records/fields/parts"
import { DIGEST_TYPES, DS_ALGORITHMS } from "@/features/zones/records/record-forms"

// The fields of DS: the key tag, the algorithm, the digest type and the
// digest in hex.
export function DsFields({ form, errors, onChange }: FieldsProps<FormOf<"DS">>) {
  const { t } = useTranslation()
  const error = useFieldError(errors)
  return (
    <>
      <RecordInput
        field="form.keyTag"
        label={t("zones.fields.keyTag")}
        value={form.keyTag}
        onChange={(keyTag) => onChange({ ...form, keyTag })}
        error={error("keyTag")}
        numeric
      />
      <RecordSelect
        field="form.algorithm"
        label={t("zones.fields.algorithm")}
        choices={DS_ALGORITHMS}
        value={form.algorithm}
        onChange={(algorithm) => onChange({ ...form, algorithm })}
        error={error("algorithm")}
      />
      <RecordSelect
        field="form.digestType"
        label={t("zones.fields.digestType")}
        choices={DIGEST_TYPES}
        value={form.digestType}
        onChange={(digestType) => onChange({ ...form, digestType })}
        error={null}
      />
      <HexInput
        field="form.digest"
        label={t("zones.fields.digest")}
        help={t("zones.fields.digestHelp")}
        value={form.digest}
        onChange={(digest) => onChange({ ...form, digest })}
        error={error("digest")}
      />
    </>
  )
}
