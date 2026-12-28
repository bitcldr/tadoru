import { useEffect, useId, useRef } from "react"
import { useTranslation } from "react-i18next"

import { CopyArea } from "@/components/forms/copy-area"
import { FormDrawerBody, FormDrawerCancel, FormDrawerFooter } from "@/components/forms/form-drawer"
import { keyClause } from "@/features/shared-keys/view"
import type { AddedTsigKey } from "@/lib/api/tsig-keys"

// The words of the armed "Close" of the view, where the close loses the secret.
const SECRET_ARMED = { word: "sharedKeys.closeUncopied", line: "sharedKeys.closeAgain" }

type SecretViewProps = {
  // The answer of the add, with no secret in it: the view keeps the secret apart.
  added: Omit<AddedTsigKey, "secret_base64">
  secret: string
  copied: boolean
  onCopied: () => void
}

// The secret that the server made, once: as base64, and as a key clause that many servers read,
// each with "Copy" where the browser has a clipboard. The clipboard needs a secure context, so a
// page over plain HTTP has no "Copy", and the user selects the text. The view counts as a change
// until one "Copy" worked, so the first close arms "Close without copying", and the second closes.
// The secret lives in the state of the drawer alone: no storage, no address, no log, no toast.
export function SecretView({ added, secret, copied, onCopied }: SecretViewProps) {
  const { t } = useTranslation()
  const id = useId()
  const secretArea = useRef<HTMLTextAreaElement>(null)
  const clause = keyClause({ name: added.name, algorithm: added.algorithm, secret_base64: secret })
  // The focus goes to the secret at the open of the view.
  useEffect(() => {
    secretArea.current?.focus()
  }, [])
  return (
    <div className="flex min-h-0 flex-1 flex-col">
      <FormDrawerBody>
        <p id={`${id}-once`} className="text-sm">
          {t("sharedKeys.secretOnce")}
        </p>
        {added.durable ? null : (
          <p className="text-sm">
            <span className="text-ochre font-semibold">{t("sharedKeys.canBeLost")}</span> {t("sharedKeys.notDurable")}
          </p>
        )}
        <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1 text-sm">
          <dt className="text-muted-foreground">{t("sharedKeys.name")}</dt>
          <dd className="font-mono break-all">{added.name}</dd>
          <dt className="text-muted-foreground">{t("sharedKeys.algorithm")}</dt>
          <dd className="font-mono">{added.algorithm}</dd>
        </dl>
        <CopyArea
          id={`${id}-secret`}
          label={t("sharedKeys.secretBase64Label")}
          text={secret}
          describedBy={`${id}-once`}
          area={secretArea}
          onCopied={onCopied}
        />
        {clause === null ? null : (
          <CopyArea id={`${id}-clause`} label={t("sharedKeys.keyClause")} text={clause} prose onCopied={onCopied} />
        )}
      </FormDrawerBody>
      <FormDrawerFooter edited={!copied} armed={SECRET_ARMED}>
        <FormDrawerCancel word="close" />
      </FormDrawerFooter>
    </div>
  )
}
