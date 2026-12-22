import { Popover as PopoverPrimitive } from "@base-ui/react/popover"
import { RiInformationLine } from "@remixicon/react"
import type { ReactNode } from "react"

import { Button } from "@/components/ui/button"
import { Popover, PopoverDescription, PopoverTitle, PopoverTrigger } from "@/components/ui/popover"
import { useIsMobile } from "@/hooks/use-mobile"
import { cn } from "@/lib/utils"

type HelpTipProps = {
  // The label of the field, which the popup takes as its title.
  label: string
  // The whole help of the field, with its context and its example.
  help: string
  // The name of the button, such as "About Server". Each page gives it from its own words.
  about: string
  // What follows the help in the popup, such as a second paragraph with a link.
  children?: ReactNode
}

// The button beside the label that opens the whole help of a field, with its
// context and its example. A tap, a click, Enter or Space opens it,
// as the popup of a donut legend opens, and a pointer that only passes over
// the form opens nothing. Escape closes it, and the focus goes back to the
// button. Its name is "About" and the label, and the popup takes the label as
// its title. The popup is 24rem wide, as the popup of a donut legend is, and
// never wider than the screen. On a phone, it always opens above the button,
// so it does not cover the input under the label: it never flips below, and a
// help taller than the room above scrolls inside. PopoverContent of
// components/ui/ passes no collisionAvoidance to its positioner, so the popup
// is built here from the parts of Base UI, with the classes of that file. The
// settings pages, the DNS client and the server log use it.
// The help keeps its side on a phone, and only moves along it to fit.
const ABOVE = { side: "none", align: "shift", fallbackAxisSide: "none" } as const

// The classes of the popup of PopoverContent in components/ui/popover.tsx.
const POPUP =
  "bg-popover text-popover-foreground ring-foreground/10 data-[side=bottom]:slide-in-from-top-2 data-[side=top]:slide-in-from-bottom-2 data-open:animate-in data-open:fade-in-0 data-open:zoom-in-95 data-closed:animate-out data-closed:fade-out-0 data-closed:zoom-out-95 z-50 flex origin-(--transform-origin) flex-col rounded-lg shadow-md ring-1 outline-hidden duration-100"

export function HelpTip({ label, help, about, children }: HelpTipProps) {
  const phone = useIsMobile()
  return (
    <Popover>
      <PopoverTrigger
        render={<Button variant="ghost" size="icon-xs" className="text-muted-foreground" aria-label={about} />}
      >
        <RiInformationLine aria-hidden="true" className="size-4" />
      </PopoverTrigger>
      <PopoverPrimitive.Portal>
        <PopoverPrimitive.Positioner
          align="start"
          side={phone ? "top" : "bottom"}
          sideOffset={4}
          collisionAvoidance={phone ? ABOVE : undefined}
          className="isolate z-50"
        >
          <PopoverPrimitive.Popup
            data-slot="popover-content"
            className={cn(
              POPUP,
              "max-h-(--available-height) w-96 max-w-(--available-width) gap-2 overflow-y-auto p-3 text-sm",
            )}
          >
            <PopoverTitle className="font-semibold">{label}</PopoverTitle>
            <PopoverDescription className="text-popover-foreground">{help}</PopoverDescription>
            {children}
          </PopoverPrimitive.Popup>
        </PopoverPrimitive.Positioner>
      </PopoverPrimitive.Portal>
    </Popover>
  )
}
