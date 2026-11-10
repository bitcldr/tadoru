import assert from "node:assert/strict"
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { test } from "node:test"

import {
  copied,
  differences,
  digestOf,
  fileHashes,
  gitPaths,
  imageEntries,
  imageFolders,
  inside,
} from "../../scripts/same-build.ts"

const SHA_P = "33f2799467177287a29260780a107ac98ea63dd6165f67fcc0d74767d0a82090"
const SHA_JS = "16cedf80ade01c62bdd1ae931d0492330c0b62bf294c08c095ce2fab21a9298d"
const SHA_EMPTY = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

test("imageEntries takes the name of each entry of console/ that a ! line lets in, and nothing else", () => {
  const text = [
    "# The web console: only the files that its build reads.",
    "**/target/",
    "console/*",
    "!console/package.json",
    "  !console/app/  ",
    "!console/types",
    "!docs/",
    "data/",
  ].join("\n")
  assert.deepEqual(imageEntries(text), ["package.json", "app", "types"])
})

test("imageEntries refuses a line that names no plain entry that the image can copy", () => {
  for (const name of [
    "",
    "/",
    "*",
    "app/*.ts",
    "lib/api/",
    "a?",
    "[ab]",
    "a\\b",
    ".",
    "..",
    "../x",
    "out/",
    "node_modules",
    "dist",
    ".env",
    ".env.local",
  ]) {
    assert.throws(() => imageEntries(`!console/${name}`), /names no plain entry/, name)
  }
})

test("imageFolders finds a folder by the disk, with or without a / in its line", () => {
  const dir = mkdtempSync(join(tmpdir(), "same-build-test-"))
  try {
    mkdirSync(join(dir, "app"))
    mkdirSync(join(dir, "types"))
    writeFileSync(join(dir, "package.json"), "{}")
    const entries = imageEntries("!console/app/\n!console/types\n!console/package.json")
    assert.deepEqual(imageFolders(entries, dir), ["app", "types"])
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})

test("inside holds a path of the copy under the copy", () => {
  assert.equal(inside("/s/image", "/s/image/app"), true)
  assert.equal(inside("/s/image", "/s/image/app/a/b.ts"), true)
  assert.equal(inside("/s/image", "/s/image/..odd"), true)
  assert.equal(inside("/s/image", "/s"), false)
  assert.equal(inside("/s/image", "/s/image"), false)
  assert.equal(inside("/s/image", "/s/image/../checkout/x"), false)
  assert.equal(inside("/s/image", "/s/imagex/app"), false)
  assert.equal(inside("/s/image", "/etc/passwd"), false)
})

test("gitPaths reads the names of git ls-files -z, a space and a new line in a name too", () => {
  assert.deepEqual(gitPaths("app/main.tsx\0docs/a b.md\0odd\nname.md\0"), [
    "app/main.tsx",
    "docs/a b.md",
    "odd\nname.md",
  ])
  assert.deepEqual(gitPaths(""), [])
})

test("fileHashes gives the SHA-256 of each file at any depth, by its path with /", () => {
  const dir = mkdtempSync(join(tmpdir(), "same-build-test-"))
  try {
    mkdirSync(join(dir, "assets"))
    writeFileSync(join(dir, "index.html"), "<p>")
    writeFileSync(join(dir, "assets", "a.js"), "js")
    assert.deepEqual(
      fileHashes(dir),
      new Map([
        ["index.html", SHA_P],
        ["assets/a.js", SHA_JS],
      ]),
    )
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})

// The value comes from Python's hashlib, with the rule of crates/console-files: the paths in the
// order of their bytes, so `Z.css` comes before `assets/a.js`, and each path, 0x00 and the 32
// bytes of the SHA-256 of its body.
test("digestOf gives the digest that the build of the server prints, in any order of the map", () => {
  const set = new Map([
    ["index.html", SHA_P],
    ["assets/a.js", SHA_JS],
    ["Z.css", SHA_EMPTY],
  ])
  const digest = "aebb95822a3ba54fe5414b66379f4ef75d358c7a3d9f65b806e7859203c7e694"
  assert.equal(digestOf(set), digest)
  assert.equal(digestOf(new Map([...set].reverse())), digest)
  assert.notEqual(digestOf(new Map([...set, ["z.css", SHA_EMPTY]])), digest)
  assert.notEqual(digestOf(new Map([...set, ["Z.css", SHA_JS]])), digest)
})

test("differences names each path that one build lacks or that has other bytes", () => {
  const a = new Map([
    ["index.html", SHA_P],
    ["assets/a.css", SHA_JS],
    ["404.html", SHA_P],
  ])
  const b = new Map([
    ["index.html", SHA_P],
    ["assets/b.css", SHA_JS],
    ["404.html", SHA_EMPTY],
  ])
  assert.deepEqual(differences(a, b), ["404.html", "assets/a.css", "assets/b.css"])
  assert.deepEqual(differences(a, new Map(a)), [])
})

test("without git, the copy of the checkout leaves out the build output and the local files", () => {
  for (const entry of [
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
    ".env",
    ".env.local",
  ]) {
    assert.equal(copied(entry), false, entry)
  }
  for (const entry of ["app", "tests", "docs", "manual", "README.md", ".gitignore", "outline"]) {
    assert.equal(copied(entry), true, entry)
  }
})
