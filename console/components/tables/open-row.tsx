import type { ComponentProps } from "react"

import { cn } from "@/lib/utils"

// The name of a row that opens in the drawer: a button that looks like the text. `label` says what the
// click does, such as "Edit laptop".
export function OpenRow({ label, className, ...props }: Omit<ComponentProps<"button">, "type"> & { label: string }) {
  return (
    <button
      type="button"
      data-open-row=""
      aria-label={label}
      className={cn("focus-visible:outline-ring rounded-sm text-left focus-visible:outline-2", className)}
      {...props}
    />
  )
}
