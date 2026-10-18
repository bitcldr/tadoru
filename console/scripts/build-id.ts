// The build ID of Next.js. By default it is random, so each build writes other
// files and the zip of the release gets another digest. The git commit is the
// same on each build of one commit (05-release.md).
import { execFileSync } from "node:child_process"

// The ID when there is no git, for example in a folder from an archive.
export const FALLBACK_BUILD_ID = "dev"

export type ReadCommit = () => string

function gitCommit(): string {
  return execFileSync("git", ["rev-parse", "HEAD"], { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] })
}

export function buildId(readCommit: ReadCommit = gitCommit): string {
  let commit = ""
  try {
    commit = readCommit().trim()
  } catch {
    // No git, or the folder is not a git checkout.
  }
  if (/^[0-9a-f]{7,64}$/.test(commit)) return commit
  console.warn(`No git commit found. The build ID is "${FALLBACK_BUILD_ID}".`)
  return FALLBACK_BUILD_ID
}
