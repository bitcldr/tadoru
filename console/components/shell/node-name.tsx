"use client"

import { useLocation } from "@tanstack/react-router"
import { useTranslation } from "react-i18next"

import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip"
import { useNodeName } from "@/hooks/use-node-name"

const FOCUS_RING = "focus-visible:ring-ring/50 rounded-md outline-none focus-visible:ring-3"

// The name of this node in the top bar, such as "Node dns1", in the place
// where the node selector of phase 05 goes. A node with no name shows
// nothing. The box takes only the room that the page name and the blocking
// switch leave, so in a full bar the name gives up its width first and ends
// in an ellipsis. The keyboard and a tap reach it, and its tooltip holds the
// whole name.
export function NodeName() {
  const { t } = useTranslation()
  const pathname = useLocation({ select: (location) => location.pathname })
  const node = useNodeName(pathname)
  if (node === null) return null
  const text = t("shell.node", { node })
  return (
    <div className="flex min-w-0 flex-1 basis-0 justify-end">
      <Tooltip>
        <TooltipTrigger
          render={
            <span
              tabIndex={0}
              className={`text-muted-foreground block max-w-64 min-w-0 truncate px-1 text-sm ${FOCUS_RING}`}
            />
          }
        >
          {text}
        </TooltipTrigger>
        <TooltipContent>{text}</TooltipContent>
      </Tooltip>
    </div>
  )
}
