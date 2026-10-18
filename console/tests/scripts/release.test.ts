import assert from "node:assert/strict"
import { mkdirSync, mkdtempSync, readFileSync, rmSync, utimesSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { after, test } from "node:test"
import { crc32, inflateRawSync } from "node:zlib"

import { FALLBACK_BUILD_ID, buildId } from "../../scripts/build-id.ts"
import { folderFiles, release, sha256Hex, sha256Line, zip } from "../../scripts/release.ts"

const TEMP = mkdtempSync(join(tmpdir(), "tadoru-release-"))
after(() => rmSync(TEMP, { recursive: true, force: true }))

const FILES: Record<string, string> = {
  "index.html": "<!doctype html><title>Tadoru</title>",
  "login/index.html": "<!doctype html><title>Log in</title>".repeat(20),
  "_next/static/chunks/a.js": "console.log(1)",
  "csp-hashes.json": '{ "script-src": [] }\n',
}

function makeFolder(name: string): string {
  const dir = join(TEMP, name)
  for (const [path, text] of Object.entries(FILES)) {
    mkdirSync(join(dir, path, ".."), { recursive: true })
    writeFileSync(join(dir, path), text)
  }
  return dir
}

type Entry = {
  path: string
  method: number
  flags: number
  time: number
  date: number
  crc: number
  size: number
  data: Buffer
}

// Reads the zip back from its end: the end record gives the central
// directory, and each record there gives its local header and its data.
function readZip(data: Buffer): Entry[] {
  const end = data.length - 22
  assert.equal(data.readUInt32LE(end), 0x06054b50)
  const count = data.readUInt16LE(end + 10)
  let at = data.readUInt32LE(end + 16)
  const entries: Entry[] = []
  for (let i = 0; i < count; i++) {
    assert.equal(data.readUInt32LE(at), 0x02014b50)
    const method = data.readUInt16LE(at + 10)
    const compressed = data.readUInt32LE(at + 20)
    const nameLength = data.readUInt16LE(at + 28)
    assert.equal(data.readUInt16LE(at + 30), 0, "no extra field")
    const offset = data.readUInt32LE(at + 42)
    assert.equal(data.readUInt32LE(offset), 0x04034b50)
    assert.equal(data.readUInt16LE(offset + 28), 0, "no extra field")
    const start = offset + 30 + data.readUInt16LE(offset + 26)
    const body = data.subarray(start, start + compressed)
    entries.push({
      path: data.toString("utf8", at + 46, at + 46 + nameLength),
      method,
      flags: data.readUInt16LE(at + 8),
      time: data.readUInt16LE(at + 12),
      date: data.readUInt16LE(at + 14),
      crc: data.readUInt32LE(at + 16),
      size: data.readUInt32LE(at + 24),
      data: method === 8 ? inflateRawSync(body) : Buffer.from(body),
    })
    at += 46 + nameLength + data.readUInt16LE(at + 30) + data.readUInt16LE(at + 32)
  }
  return entries
}

test("two runs over one folder give one digest", () => {
  const dir = makeFolder("same")
  const first = release(dir, join(TEMP, "dist-1"), "1.2.3")
  const second = release(dir, join(TEMP, "dist-2"), "1.2.3")
  assert.equal(first.digest, second.digest)
  assert.deepEqual(readFileSync(first.zipPath), readFileSync(second.zipPath))
})

test("two folders with the same files give one digest, whatever their times", () => {
  const one = makeFolder("one")
  const two = makeFolder("two")
  utimesSync(join(two, "index.html"), new Date("2001-02-03"), new Date("2001-02-03"))
  assert.equal(sha256Hex(zip(folderFiles(one))), sha256Hex(zip(folderFiles(two))))
})

test("the .sha256 file has the format of sha256sum", () => {
  const result = release(makeFolder("sum"), join(TEMP, "dist-sum"), "0.1.0")
  assert.ok(result.zipPath.endsWith("tadoru-console-0.1.0.zip"))
  assert.equal(result.sumPath, `${result.zipPath}.sha256`)
  const line = readFileSync(result.sumPath, "utf8")
  assert.match(line, /^[0-9a-f]{64} {2}tadoru-console-0\.1\.0\.zip\n$/)
  assert.equal(line, `${sha256Hex(readFileSync(result.zipPath))}  tadoru-console-0.1.0.zip\n`)
  assert.equal(sha256Line("ab", "x.zip"), "ab  x.zip\n")
})

test("the central directory holds each file with its size and its CRC, sorted by path", () => {
  const entries = readZip(zip(folderFiles(makeFolder("read"))))
  const paths = Object.keys(FILES).sort()
  assert.deepEqual(
    entries.map((entry) => entry.path),
    paths,
  )
  for (const entry of entries) {
    const text = Buffer.from(FILES[entry.path] ?? "")
    assert.equal(entry.size, text.length, entry.path)
    assert.equal(entry.crc, crc32(text), entry.path)
    assert.deepEqual(entry.data, text, entry.path)
    assert.equal(entry.time, 0, entry.path)
    assert.equal(entry.date, (1 << 5) | 1, entry.path)
  }
  assert.equal(entries.find((entry) => entry.path === "login/index.html")?.method, 8, "a long file is deflated")
})

test("a file that does not get smaller is stored as it is", () => {
  const entries = readZip(zip([{ path: "a.txt", data: Buffer.from("a") }]))
  assert.equal(entries[0]?.method, 0)
  assert.deepEqual(entries[0]?.data, Buffer.from("a"))
})

test("a path that is not ASCII keeps its UTF-8 bytes, and every entry has the UTF-8 flag", () => {
  const entries = readZip(zip([{ path: "caf\u00e9/index.html", data: Buffer.from("x") }]))
  assert.equal(entries[0]?.path, "caf\u00e9/index.html")
  assert.equal(entries[0]?.flags, 1 << 11)
})

test("more files than a zip without zip64 holds fail with a message", () => {
  const files = Array.from({ length: 0x10000 }, (_, index) => ({ path: `f${index}`, data: Buffer.alloc(0) }))
  assert.throws(() => zip(files), /at most 65535 files/)
})

test("an empty folder gives an empty zip", () => {
  const data = zip([])
  assert.equal(data.length, 22)
  assert.deepEqual(readZip(data), [])
})

test("the build ID is the git commit", () => {
  const commit = "ae4492dfa1660706a22ce03c02a4baac1bc2093d"
  assert.equal(
    buildId(() => `${commit}\n`),
    commit,
  )
})

test("the build ID falls back to a fixed value without git", () => {
  const warn = console.warn
  console.warn = () => {}
  try {
    assert.equal(
      buildId(() => {
        throw new Error("git: command not found")
      }),
      FALLBACK_BUILD_ID,
    )
    assert.equal(
      buildId(() => "not a commit"),
      FALLBACK_BUILD_ID,
    )
  } finally {
    console.warn = warn
  }
})
