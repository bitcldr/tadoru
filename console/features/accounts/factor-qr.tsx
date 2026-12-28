import { useTranslation } from "react-i18next"

import { QrCode } from "@/components/feedback/qr-code"
import { qrRows } from "@/lib/qr"

// The link of the secret as a QR code. The code is made here in the browser, and the link goes nowhere else.
export function FactorQr({ link }: { link: string }) {
  const { t } = useTranslation()
  return <QrCode rows={qrRows(link)} label={t("factor.qrLabel")} />
}
