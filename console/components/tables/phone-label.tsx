// The label of a cell on a phone, where a table hides its header row. It
// says what the value is, as the header says on a wide screen
// (03-design-system.md, "Words"). It shows in the interface face, also in a
// cell of the mono face, and ends with a space, so a copy or a screen reader
// keeps the label apart from the value. Where the header stays for a screen
// reader (`sr-only`), the label is `hidden` from it, so it is not read twice.
export function PhoneLabel({ text, hidden = false }: { text: string; hidden?: boolean }) {
  return (
    <span aria-hidden={hidden || undefined} className="text-muted-foreground mr-1 font-sans font-normal md:hidden">
      {`${text} `}
    </span>
  )
}
