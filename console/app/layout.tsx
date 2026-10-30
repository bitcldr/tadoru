import type { Metadata } from "next"

import { Providers } from "@/components/providers"
import en from "@/i18n/locales/en/common.json"
import { cn } from "@/lib/utils"

import { atkinson, atkinsonMono } from "./fonts"
import "./globals.css"

// The metadata is static in the export, so it reads the English strings from the locale file. The
// root layout is a server component, and the react-i18next instance of i18n/ runs in the browser.
export const metadata: Metadata = {
  title: en.app.name,
  description: en.app.description,
}

export default function RootLayout({ children }: Readonly<{ children: React.ReactNode }>) {
  return (
    <html lang="en" suppressHydrationWarning className={cn(atkinson.variable, atkinsonMono.variable)}>
      <head>
        {/* public/theme.js sets the theme class on <html>. It is a file, so the policy needs no hash. */}
        {/* eslint-disable-next-line @next/next/no-sync-scripts -- the theme must apply before the first paint */}
        <script src="/theme.js" />
      </head>
      <body>
        <Providers>{children}</Providers>
      </body>
    </html>
  )
}
