import { useTranslation } from "react-i18next"

// The title of the dialog of an entry that the user changes, such as
// "Change ads.example.com", with the name or the pattern in the mono face.
// The words around it come from the text of the title, so a language can
// move them. `title` is the key of that text, with the name in `{{name}}`.
export function EditTitle({ text, title = "rules.dialog.editTitle" }: { text: string; title?: string }) {
  const { t } = useTranslation()
  const [before = "", after = ""] = t(title, { name: "\u0000" }).split("\u0000")
  return (
    <>
      {before}
      <span className="font-mono">{text}</span>
      {after}
    </>
  )
}
