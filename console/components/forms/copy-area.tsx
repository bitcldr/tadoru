import { useRef, useState } from "react"
import { useTranslation } from "react-i18next"

import { Button } from "@/components/ui/button"
import { Field, FieldLabel } from "@/components/ui/field"
import { Textarea } from "@/components/ui/textarea"

type CopyAreaProps = {
  id: string
  label: string
  text: string
  describedBy?: string
  area?: React.RefObject<HTMLTextAreaElement | null>
  // The text has spaces, such as the key clause: a line breaks at a space, and in a word only where
  // the word does not fit. Without it, a line breaks at any letter, as the base64 of a secret needs.
  prose?: boolean
  onCopied?: () => void
}

// A read-only text area in the mono face that wraps, so the whole text shows at 360 px, with "Copy"
// beside it. A focus selects all of it. A copy that fails selects the text, so the user copies it by
// hand.
export function CopyArea({ id, label, text, describedBy, area, prose = false, onCopied }: CopyAreaProps) {
  const { t } = useTranslation()
  const own = useRef<HTMLTextAreaElement>(null)
  const ref = area ?? own
  const [copied, setCopied] = useState(false)
  const canCopy = typeof navigator !== "undefined" && navigator.clipboard !== undefined
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(text)
      setCopied(true)
      onCopied?.()
    } catch {
      ref.current?.select()
    }
  }
  return (
    <Field>
      <FieldLabel htmlFor={id}>{label}</FieldLabel>
      <div className="flex items-start gap-2">
        <Textarea
          id={id}
          ref={ref}
          readOnly
          value={text}
          aria-describedby={describedBy}
          spellCheck={false}
          autoComplete="off"
          className={prose ? "font-mono [overflow-wrap:anywhere]" : "font-mono break-all"}
          onFocus={(event) => event.currentTarget.select()}
        />
        {canCopy ? (
          <Button type="button" variant="outline" onClick={() => void copy()}>
            {copied ? t("yourAccount.copied") : t("yourAccount.copy")}
          </Button>
        ) : null}
      </div>
    </Field>
  )
}
