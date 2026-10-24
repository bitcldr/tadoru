"use client"

import type { ComponentProps } from "react"

import { TabsTrigger } from "@/components/ui/tabs"

// One tab of the tabs of a page, such as the settings pages and Your
// account. The tab keeps the width of its label, so a long label does not
// squeeze the others.
export function PageTab(props: Omit<ComponentProps<typeof TabsTrigger>, "className">) {
  return <TabsTrigger className="flex-none px-2.5" {...props} />
}
