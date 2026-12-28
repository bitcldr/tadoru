import { useQuery } from "@tanstack/react-query"
import { useTranslation } from "react-i18next"

import { ChoiceBox } from "@/components/forms/choice-box"
import { NavLink } from "@/components/nav/link"
import { Button } from "@/components/ui/button"
import { keyNames, keyNote } from "@/features/settings/shared-key"
import { tsigKeysQuery } from "@/lib/api/tsig-keys"
import { problemText } from "@/lib/feedback/problem-message"
import { SHARED_KEYS_PATH } from "@/lib/navigation"
import { cn } from "@/lib/utils"
import { useCan } from "@/hooks/use-can"

type SharedKeyFieldProps = {
  id: string
  "aria-invalid": true | undefined
  "aria-describedby": string
  // The value in the file: a name, or null for none.
  value: unknown
  // The name of the pick, or "" for none.
  input: string
  onInput: (name: string) => void
}

// The input of a setting that names a shared key: "No key", then the keys that
// the server holds. Only a user who can change the setting gets this input. The keys
// need the right to change the node, and a user without it sees a line in their place. Where the read
// fails, or without that right, the list keeps the key of the file and the pick,
// and the words of the problem stand under it with "Try again".
export function SharedKeyField({ id, value, input, onInput, ...aria }: SharedKeyFieldProps) {
  const { t } = useTranslation()
  const seesKeys = useCan("node", "modify")
  const read = useQuery({ ...tsigKeysQuery(), enabled: seesKeys })
  const note = read.data === undefined ? null : keyNote(read.data, input)
  const failed = read.data === undefined && read.error !== null
  const noteId = `${id}-keys`
  return (
    <>
      <ChoiceBox
        id={id}
        aria-invalid={aria["aria-invalid"]}
        aria-describedby={`${aria["aria-describedby"]} ${noteId}`}
        className="@4xl:w-full"
        value={input}
        choices={[
          { value: "", label: t("settings.sharedKey.none") },
          ...keyNames(read.data, value, input).map((name) => ({ value: name, label: name, mono: true })),
        ]}
        onValueChange={onInput}
      />
      <div id={noteId} className="flex flex-col items-start gap-2 text-sm empty:hidden">
        {!seesKeys ? (
          <p className="text-muted-foreground">{t("feedback.closedList")}</p>
        ) : failed ? (
          <>
            <p className="text-crimson">{t("settings.sharedKey.unread")}</p>
            <p className="text-muted-foreground break-words">{problemText(read.error, t)}</p>
            <Button variant="outline" size="sm" disabled={read.isFetching} onClick={() => void read.refetch()}>
              {t("feedback.tryAgain")}
            </Button>
          </>
        ) : read.data === undefined ? (
          <p className="text-muted-foreground">{t("settings.sharedKey.reading")}</p>
        ) : note !== null ? (
          <>
            <p className={cn("break-words", note.warns ? "text-ochre" : "text-muted-foreground")}>
              {t(note.key, note.values)}
            </p>
            <NavLink to={SHARED_KEYS_PATH} className="underline underline-offset-4">
              {t("settings.sharedKey.open")}
            </NavLink>
          </>
        ) : null}
      </div>
    </>
  )
}
