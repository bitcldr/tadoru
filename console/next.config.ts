import type { NextConfig } from "next"
import { PHASE_DEVELOPMENT_SERVER } from "next/constants"

import { buildId } from "./scripts/build-id.ts"

// Tadoru embeds the build and serves it at `/` on `console_listen`, beside the `/api` routes.
// So the build is a static export with no base path, and the browser calls `/api` on its own origin.
const shared: NextConfig = {
  trailingSlash: true,
  images: { unoptimized: true },
  poweredByHeader: false,
  reactStrictMode: true,
}

export default function config(phase: string): NextConfig {
  if (phase !== PHASE_DEVELOPMENT_SERVER) {
    // The build ID comes from the git commit, so two builds of one commit give one zip file.
    return { ...shared, output: "export", generateBuildId: async () => buildId() }
  }
  // A static export refuses rewrites, so the dev server forwards `/api` only in development.
  // The browser then still sees one origin, as it does on `console_listen`.
  const target = process.env.TADORU_API_URL ?? "http://127.0.0.1:8080"
  return {
    ...shared,
    async rewrites() {
      return [{ source: "/api/:path*", destination: `${target}/api/:path*` }]
    },
  }
}
