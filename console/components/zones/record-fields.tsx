"use client"

import { AddressFields } from "@/components/zones/fields/address"
import { AplFields } from "@/components/zones/fields/apl"
import { CaaFields } from "@/components/zones/fields/caa"
import { DhcidFields } from "@/components/zones/fields/dhcid"
import { DsFields } from "@/components/zones/fields/ds"
import { HinfoFields } from "@/components/zones/fields/hinfo"
import { MxFields } from "@/components/zones/fields/mx"
import { NameFields } from "@/components/zones/fields/name"
import { NaptrFields } from "@/components/zones/fields/naptr"
import { RpFields } from "@/components/zones/fields/rp"
import { SrvFields } from "@/components/zones/fields/srv"
import { SshfpFields } from "@/components/zones/fields/sshfp"
import { TlsaFields } from "@/components/zones/fields/tlsa"
import { TxtFields } from "@/components/zones/fields/txt"
import { UriFields } from "@/components/zones/fields/uri"
import type { FormErrors, RecordForm } from "@/lib/zones/record-forms"

type RecordFormFieldsProps = {
  form: RecordForm
  apex: string
  errors: FormErrors
  onChange: (form: RecordForm) => void
}

// The fields of the data of one record type, in one column. The fields of
// each type live in `fields/`, and the pieces that they share in
// `fields/parts.tsx`. Each field carries `data-record-field="form.<field>"`,
// so the dialog can move the focus to the first field with an error.
export function RecordFormFields({ form, apex, errors, onChange }: RecordFormFieldsProps): React.JSX.Element {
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
      return <TlsaFields form={form} errors={errors} onChange={onChange} />
    case "APL":
      return <AplFields form={form} errors={errors} onChange={onChange} />
    case "DHCID":
      return <DhcidFields form={form} errors={errors} onChange={onChange} />
  }
}
