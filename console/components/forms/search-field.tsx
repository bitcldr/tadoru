import { RiCloseLine, RiSearchLine } from "@remixicon/react"

import { InputGroup, InputGroupAddon, InputGroupButton, InputGroupInput } from "@/components/ui/input-group"

type SearchFieldProps = {
  value: string
  onChange: (value: string) => void
  // The input, which takes the focus back after a click on the cross.
  inputRef: React.RefObject<HTMLInputElement | null>
  // The name of the field, the hint in it, and the name of the cross.
  words: { label: string; hint: string; clear: string }
  // The width of the field, such as max-w-sm.
  className?: string
  mono?: boolean
  // The text is one that the list cannot search for, and the id of the line that says so.
  invalid?: boolean
  describedBy?: string
}

// The search of a list, the same on every page: one field with the lens before the text and a
// button that clears it while it holds text. The list follows the text while the user types.
export function SearchField({
  value,
  onChange,
  inputRef,
  words,
  className,
  mono = false,
  invalid,
  describedBy,
}: SearchFieldProps) {
  return (
    <InputGroup className={className}>
      <InputGroupAddon align="inline-start">
        <RiSearchLine aria-hidden="true" />
      </InputGroupAddon>
      <InputGroupInput
        ref={inputRef}
        type="search"
        value={value}
        onChange={(event) => onChange(event.target.value)}
        placeholder={words.hint}
        aria-label={words.label}
        aria-invalid={invalid || undefined}
        aria-describedby={describedBy}
        autoComplete="off"
        autoCapitalize="none"
        spellCheck={false}
        // The browser draws its own clear button in a search field. This
        // field has one that every browser shows the same way.
        className={`[&::-webkit-search-cancel-button]:appearance-none ${mono ? "font-mono placeholder:font-sans" : ""}`}
      />
      {value === "" ? null : (
        <InputGroupAddon align="inline-end">
          <InputGroupButton
            size="icon-xs"
            aria-label={words.clear}
            onClick={() => {
              onChange("")
              inputRef.current?.focus()
            }}
          >
            <RiCloseLine aria-hidden="true" />
          </InputGroupButton>
        </InputGroupAddon>
      )}
    </InputGroup>
  )
}
