// The version of the server, from GET /api/info, for the line under "Help"
// in the sidebar. The design is in docs/01-foundation/01-shell.md.

import type { Info } from "./api/info.ts"
import type { Phrase } from "./phrase.ts"

// The short form of a commit, as git prints it.
const SHORT_BUILD = 8

// "Version 0.1.0 (build c1847881)". A server that did not know its commit
// gives no build.
export function versionPhrase(info: Info): Phrase {
  const { version, build } = info
  return build
    ? { key: "shell.versionBuild", values: { version, build: build.slice(0, SHORT_BUILD) } }
    : { key: "shell.version", values: { version } }
}
