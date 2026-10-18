import type { Metadata } from "next"

import { Providers } from "@/components/providers"
import { cn } from "@/lib/utils"

import { atkinson, atkinsonMono } from "./fonts"
import "./globals.css"

export const metadata: Metadata = {
  title: "Tadoru",
  description: "The console of a Tadoru DNS and DHCP server",
}

export default function RootLayout({ children }: Readonly<{ children: React.ReactNode }>) {
  return (
    <html lang="en" suppressHydrationWarning className={cn(atkinson.variable, atkinsonMono.variable)}>
      <body>
        <Providers>{children}</Providers>
      </body>
    </html>
  )
}
