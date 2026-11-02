import { CodeTip } from "@/components/feedback/code-tip"

type PhoneLabelProps =
  | { text: string; hidden?: boolean; info?: never }
  // A label that is a code, such as "TTL", with its plain description. A
  // hidden label holds no tip, because a screen reader cannot reach it.
  | { text: string; hidden?: false; info: string }

// The label of a cell on a phone, where a table hides its header row. It
// says what the value is, as the header says on a wide screen
// (03-design-system.md, "Words"). It shows in the interface face, also in a
// cell of the mono face, and ends with a space, so a copy or a screen reader
// keeps the label apart from the value. Where the header stays for a screen
// reader (`sr-only`), the label is `hidden` from it, so it is not read twice.
// With `info`, the label opens its description as the header does (CodeTip).
export function PhoneLabel({ text, hidden = false, info }: PhoneLabelProps) {
  return (
    <span aria-hidden={hidden || undefined} className="text-muted-foreground mr-1 font-sans font-normal md:hidden">
      {info === undefined ? text : <CodeTip info={info}>{text}</CodeTip>}{" "}
    </span>
  )
}
