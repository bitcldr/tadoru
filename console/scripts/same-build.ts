// Builds the console two times and compares the two out/ folders (`pnpm check:same-build`). One
// build reads a copy of the checkout: the files that git tracks or does not ignore. The other
// reads a copy of only the entries that the image of the server copies, which the root
// .dockerignore names. So tests/, docs/ and manual/ are not there. Tailwind reads only the sources
// that app/globals.css names, so the two builds must give the same files and the same digest.
// Both builds run with the Node of this machine, not in the Docker stage of the image. The check
// needs node_modules/ and two full builds, so it is a script that a person runs by hand, not a
// unit test. CI is to run it later, in the console job (decision 471). It leaves out/ as it was.
import { type ChildProcess, spawn, spawnSync } from "node:child_process"
import { createHash } from "node:crypto"
import {
  cpSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  realpathSync,
  rmSync,
  statSync,
  symlinkSync,
} from "node:fs"
import { tmpdir } from "node:os"
import { dirname, isAbsolute, join, relative, resolve, sep } from "node:path"

import { filesUnder } from "./files.ts"

// Where git cannot list the files, the copy of the checkout takes each top-level entry but these:
// what the build and the tools write, and the local files of a person and of an agent, which
// .gitignore names. The copy also leaves out each `.env` file, the local settings of a person.
export const NOT_COPIED = [
  "node_modules",
  "out",
  "dist",
  "coverage",
  ".pnpm-store",
  ".claude",
  ".remember",
  "AGENTS.md",
  "CLAUDE.md",
  "CLAUDE.local.md",
]

export function copied(entry: string): boolean {
  return !NOT_COPIED.includes(entry) && !entry.startsWith(".env")
}

// The paths of `git ls-files -z`: the names end with a 0x00 byte each.
export function gitPaths(output: string): string[] {
  return output.split("\0").filter((path) => path !== "")
}

// The files of the checkout, as paths relative to the console: the files that git tracks, and the
// new files that git does not ignore, as the packaging test of the server lists them. Without git,
// it gives null.
function gitFiles(root: string): string[] | null {
  const run = spawnSync("git", ["ls-files", "-z", "--cached", "--others", "--exclude-standard", "--", "."], {
    cwd: root,
    encoding: "utf8",
    maxBuffer: 64 * 1024 * 1024,
  })
  return run.status === 0 ? gitPaths(run.stdout) : null
}

// The entries of console/ that a build of the image can never use, so a line that lets one in is
// refused.
const NEVER_IN_IMAGE = ["out", "node_modules", "dist"]

// The entries of console/ that the image copies, as the root .dockerignore names them after
// `!console/`: `app` for `!console/app/`, `package.json` for `!console/package.json`. Each one must
// be one plain name, with at most one `/` at its end. A pattern, a deeper path, `.`, `..`, a
// folder that the build writes and a `.env` file are refused, because the copy would not then be
// what the image holds. The later rules of the file, such as `**/target/` and `**/fuzz/`, are not
// applied: no folder of the console has those names.
export function imageEntries(dockerignore: string): string[] {
  return dockerignore
    .split("\n")
    .map((line) => line.trim())
    .filter((line) => line.startsWith("!console/"))
    .map((line) => {
      const name = line.slice("!console/".length).replace(/\/$/, "")
      const plain = name !== "" && name !== "." && name !== ".." && !/[*?[\\/]/.test(name)
      if (!plain || NEVER_IN_IMAGE.includes(name) || name.startsWith(".env")) {
        throw new Error(`the .dockerignore line "${line}" names no plain entry of console/ that the image can copy`)
      }
      return name
    })
}

// The entries that are folders in the console, whatever the line of .dockerignore ends with.
export function imageFolders(entries: string[], root: string): string[] {
  return entries.filter((entry) => statSync(join(root, entry)).isDirectory())
}

// Whether a path lies under the folder.
export function inside(folder: string, path: string): boolean {
  const rest = relative(folder, path)
  return rest !== "" && rest !== ".." && !rest.startsWith(`..${sep}`) && !isAbsolute(rest)
}

// The SHA-256 of each file under the folder, by its path with `/`.
export function fileHashes(dir: string): Map<string, string> {
  return new Map(
    filesUnder(dir).map((file) => [
      relative(dir, file).split(sep).join("/"),
      createHash("sha256").update(readFileSync(file)).digest("hex"),
    ]),
  )
}

// The digest of a build, as the build of the server prints it (crates/console-files, check.rs):
// for each file in the order of the bytes of its path, the path, one 0x00 byte and the 32 bytes of
// the SHA-256 of the body. The server prints the first 16 digits.
export function digestOf(hashes: Map<string, string>): string {
  const paths = [...hashes.keys()].sort((a, b) => Buffer.compare(Buffer.from(a), Buffer.from(b)))
  const all = createHash("sha256")
  for (const path of paths) {
    all.update(path)
    all.update(Buffer.from([0]))
    all.update(Buffer.from(hashes.get(path) ?? "", "hex"))
  }
  return all.digest("hex")
}

// Each path that only one build has, or that the two builds give with other bytes, sorted.
export function differences(a: Map<string, string>, b: Map<string, string>): string[] {
  const paths = new Set([...a.keys(), ...b.keys()])
  return [...paths].filter((path) => a.get(path) !== b.get(path)).sort()
}

// Copies one entry of the console into the copy, after a check that it stays in the copy.
function copy(root: string, to: string, path: string): void {
  const target = join(to, path)
  if (!inside(to, target)) throw new Error(`${path} would leave the copy ${to}`)
  mkdirSync(dirname(target), { recursive: true })
  cpSync(join(root, path), target, { recursive: true })
}

// Runs one step in a folder, and fails when it ends with a code other than 0 or with a signal.
type Step = (args: string[], folder: string) => Promise<void>

// Runs the steps of `pnpm build` after the type check in a copy, with node_modules/ of the
// checkout. The type check writes no file, so it cannot change out/.
async function build(folder: string, modules: string, step: Step): Promise<Map<string, string>> {
  symlinkSync(modules, join(folder, "node_modules"), "dir")
  await step([join(folder, "node_modules", "vite", "bin", "vite.js"), "build", "--logLevel", "error"], folder)
  await step(["scripts/not-found.ts"], folder)
  await step(["scripts/csp-hashes.ts"], folder)
  return fileHashes(join(folder, "out"))
}

if (import.meta.main) {
  const root = resolve(import.meta.dirname, "..")
  const dockerignore = join(root, "..", ".dockerignore")
  if (!existsSync(dockerignore)) throw new Error(`${dockerignore} is missing: the check reads the list of the image`)
  // A signal ends the script only after the scratch folder is gone. The handler stops the step
  // that runs and each later step, and the finally below deletes the copies.
  let signal: NodeJS.Signals | null = null
  let running: ChildProcess | null = null
  const stop = (name: NodeJS.Signals) => {
    signal = name
    running?.kill(name)
  }
  process.once("SIGINT", stop)
  process.once("SIGTERM", stop)
  const step: Step = (args, folder) =>
    new Promise((done, fail) => {
      if (signal !== null) return fail(new Error(`the check stopped on ${signal}`))
      const child = spawn(process.execPath, args, { cwd: folder, stdio: ["ignore", "ignore", "inherit"] })
      running = child
      child.once("error", fail)
      child.once("exit", (code, killed) => {
        running = null
        const why = killed ?? signal ?? (code === 0 ? null : `exit ${code}`)
        if (why === null) done()
        else fail(new Error(`${args.join(" ")} failed in ${folder} (${why})`))
      })
    })
  const scratch = mkdtempSync(join(tmpdir(), "tadoru-same-build-"))
  try {
    const modules = realpathSync(join(root, "node_modules"))
    const checkout = join(scratch, "checkout")
    const files = gitFiles(root)
    if (files === null) {
      for (const entry of readdirSync(root).filter(copied)) copy(root, checkout, entry)
    } else {
      // A file that git tracks can be gone from the disk, before its delete is committed.
      for (const file of files.filter((path) => existsSync(join(root, path)))) copy(root, checkout, file)
    }
    const image = join(scratch, "image")
    for (const entry of imageEntries(readFileSync(dockerignore, "utf8"))) copy(root, image, entry)
    const full = await build(checkout, modules, step)
    const alone = await build(image, modules, step)
    console.log(`The checkout:          ${full.size} files, digest ${digestOf(full).slice(0, 16)}`)
    console.log(`The files of the image: ${alone.size} files, digest ${digestOf(alone).slice(0, 16)}`)
    const changed = differences(full, alone)
    if (changed.length > 0) {
      console.error(`The two builds differ in ${changed.join(", ")}`)
      process.exitCode = 1
    } else {
      console.log("The two builds give the same out/")
    }
  } finally {
    rmSync(scratch, { recursive: true, force: true })
  }
}
