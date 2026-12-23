import { useTranslation } from "react-i18next"

import { SwitchField } from "@/components/forms/switch-field"
import { FieldError } from "@/components/ui/field"
import { ListField } from "@/features/zones/list-field"

// How a secondary and its primaries over TLS or QUIC prove who they are: the
// pins of the primaries as typed, one on each line, and whether the secondary
// shows them the client certificate of this server.
export type PrimaryChecks = { pins: string; clientCertificate: boolean }

type PrimaryCheckFieldsProps = {
  value: PrimaryChecks
  onChange: (change: Partial<PrimaryChecks>) => void
  // The words of the server under each field, or null.
  pinsError: string | null
  certificateError: string | null
  // The ids of the two inputs, which a refusal moves the focus to.
  pinsId: string
  certificateId: string
}

// The two fields of a secondary for primaries over TLS or QUIC. They stay on
// beside plain primaries. The server refuses them there with fixed words that do not say why, so a
// form that offers them beside plain primaries gives the reason in its errors.
export function PrimaryCheckFields({
  value,
  onChange,
  pinsError,
  certificateError,
  pinsId,
  certificateId,
}: PrimaryCheckFieldsProps) {
  const { t } = useTranslation()
  const errorId = `${certificateId}-error`
  return (
    <>
      <ListField
        id={pinsId}
        label="zones.newSecondary.pins"
        help="zones.newSecondary.pinsHelp"
        value={value.pins}
        onChange={(pins) => onChange({ pins })}
        error={pinsError}
      />
      <div className="flex flex-col gap-2">
        <SwitchField
          id={certificateId}
          label={t("zones.newSecondary.clientCertificate")}
          help={t("zones.newSecondary.clientCertificateHelp")}
          checked={value.clientCertificate}
          onCheckedChange={(clientCertificate) => onChange({ clientCertificate })}
          errorId={certificateError === null ? undefined : errorId}
        />
        {certificateError === null ? null : <FieldError id={errorId}>{certificateError}</FieldError>}
      </div>
    </>
  )
}
