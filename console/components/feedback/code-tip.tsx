import { Popover, PopoverContent, PopoverDescription, PopoverTrigger } from "@/components/ui/popover"

type CodeTipProps = {
  // The short word, such as "AAAA", "TTL" or "DNSSEC". It names the popup.
  children: string
  // Its plain description, or null where the console has none. Then the code
  // shows as plain text.
  info: string | null
  className?: string
}

// A code with its plain description in a small popup (03-design-system.md,
// "Words"). A tap, a click, Enter or Space opens it, and so does a pointer
// that rests on it. A dotted line under the code says that it opens. A screen
// reader hears the popup by the code, with the description as its text.
export function CodeTip({ children, info, className }: CodeTipProps) {
  if (info === null) return <span className={className}>{children}</span>
  return (
    <Popover>
      <PopoverTrigger
        openOnHover
        delay={300}
        render={
          <button
            type="button"
            className={`decoration-muted-foreground cursor-help underline decoration-dotted underline-offset-4 ${className ?? ""}`}
          />
        }
      >
        {children}
      </PopoverTrigger>
      <PopoverContent aria-label={children} className="w-auto max-w-xs px-3 py-2 font-sans text-sm font-normal">
        <PopoverDescription className="text-popover-foreground">{info}</PopoverDescription>
      </PopoverContent>
    </Popover>
  )
}
