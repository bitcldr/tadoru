import { AddressFields } from "@/features/zones/records/fields/address"
import { AplFields } from "@/features/zones/records/fields/apl"
import { CaaFields } from "@/features/zones/records/fields/caa"
import { DhcidFields } from "@/features/zones/records/fields/dhcid"
import { DsFields } from "@/features/zones/records/fields/ds"
import { HinfoFields } from "@/features/zones/records/fields/hinfo"
import { MxFields } from "@/features/zones/records/fields/mx"
import { NameFields } from "@/features/zones/records/fields/name"
import { NaptrFields } from "@/features/zones/records/fields/naptr"
import { RpFields } from "@/features/zones/records/fields/rp"
import { SrvFields } from "@/features/zones/records/fields/srv"
import { SshfpFields } from "@/features/zones/records/fields/sshfp"
import { SvcbFields } from "@/features/zones/records/fields/svcb"
import { TlsaFields } from "@/features/zones/records/fields/tlsa"
import { TxtFields } from "@/features/zones/records/fields/txt"
import { UriFields } from "@/features/zones/records/fields/uri"
import type { FormErrors, RecordForm } from "@/features/zones/records/record-forms"

type RecordFormFieldsProps = {
  form: RecordForm
  apex: string
  errors: FormErrors
  onChange: (form: RecordForm) => void
  // A change that comes later, such as the data of PEM text. It gives null
  // where the form no longer takes it.
  onLater: (update: (form: RecordForm) => RecordForm | null) => void
}

// The fields of the data of one record type, in one column. The fields of
// each type live in `fields/`, and the pieces that they share in
// `fields/parts.tsx`. Each field carries `data-record-field="form.<field>"`,
// so the dialog can move the focus to the first field with an error.
export function RecordFormFields({ form, apex, errors, onChange, onLater }: RecordFormFieldsProps): React.JSX.Element {
  switch (form.type) {
    case "A":
    case "AAAA":
      return <AddressFields form={form} errors={errors} onChange={onChange} />
    case "CNAME":
    case "DNAME":
    case "PTR":
    case "NS":
      return <NameFields form={form} apex={apex} errors={errors} onChange={onChange} />
    case "MX":
      return <MxFields form={form} apex={apex} errors={errors} onChange={onChange} />
    case "TXT":
      return <TxtFields form={form} errors={errors} onChange={onChange} />
    case "HINFO":
      return <HinfoFields form={form} errors={errors} onChange={onChange} />
    case "RP":
      return <RpFields form={form} apex={apex} errors={errors} onChange={onChange} />
    case "SRV":
      return <SrvFields form={form} apex={apex} errors={errors} onChange={onChange} />
    case "URI":
      return <UriFields form={form} errors={errors} onChange={onChange} />
    case "NAPTR":
      return <NaptrFields form={form} apex={apex} errors={errors} onChange={onChange} />
    case "CAA":
      return <CaaFields form={form} errors={errors} onChange={onChange} />
    case "DS":
      return <DsFields form={form} errors={errors} onChange={onChange} />
    case "SSHFP":
      return <SshfpFields form={form} errors={errors} onChange={onChange} />
    case "TLSA":
      return <TlsaFields form={form} errors={errors} onChange={onChange} onLater={onLater} />
    case "APL":
      return <AplFields form={form} errors={errors} onChange={onChange} />
    case "DHCID":
      return <DhcidFields form={form} errors={errors} onChange={onChange} />
    case "SVCB":
    case "HTTPS":
      return <SvcbFields form={form} apex={apex} errors={errors} onChange={onChange} />
  }
}
