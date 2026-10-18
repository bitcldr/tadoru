// Zips out/ into dist/ after `pnpm build` (05-release.md, ADR-004):
// - dist/tadoru-console-<version>.zip
// - dist/tadoru-console-<version>.zip.sha256, in the format of sha256sum.
// The server pins the digest of the zip, so two runs over one folder must give
// one zip. Every entry has the time 1980-01-01 00:00, the entries are sorted by
// path, and no entry has an extra field.
import { createHash } from "node:crypto"
import { mkdirSync, readFileSync, writeFileSync } from "node:fs"
import { join, relative, resolve, sep } from "node:path"
import { crc32, deflateRawSync } from "node:zlib"

import { filesUnder } from "./files.ts"

// 1980-01-01 00:00 in the MS-DOS format of the zip: the date is
// (year - 1980) << 9 | month << 5 | day, and the time is 0.
const DOS_DATE = (1 << 5) | 1
const DOS_TIME = 0
const VERSION = 20 // 2.0, the first version with deflate
const UTF8_NAMES = 1 << 11
const STORED = 0
const DEFLATED = 8
const MAX_ENTRIES = 0xffff
const MAX_SIZE = 0xffffffff

// The signature and the fixed size of each record of the zip format.
const LOCAL_SIGNATURE = 0x04034b50
const LOCAL_SIZE = 30
const CENTRAL_SIGNATURE = 0x02014b50
const CENTRAL_SIZE = 46
const END_SIGNATURE = 0x06054b50
const END_SIZE = 22

export type ZipFile = { path: string; data: Buffer }

// Every file under the folder, at any depth, with a path that uses "/".
export function folderFiles(dir: string): ZipFile[] {
  return filesUnder(dir).map((file) => ({ path: relative(dir, file).split(sep).join("/"), data: readFileSync(file) }))
}

function compare(a: ZipFile, b: ZipFile): number {
  return Buffer.compare(Buffer.from(a.path, "utf8"), Buffer.from(b.path, "utf8"))
}

export function zip(files: ZipFile[]): Buffer {
  if (files.length > MAX_ENTRIES) throw new Error(`A zip without zip64 holds at most ${MAX_ENTRIES} files`)
  const locals: Buffer[] = []
  const centrals: Buffer[] = []
  let offset = 0
  for (const file of [...files].sort(compare)) {
    const name = Buffer.from(file.path, "utf8")
    const deflated = deflateRawSync(file.data, { level: 9 })
    // A file that does not get smaller is stored as it is.
    const method = deflated.length < file.data.length ? DEFLATED : STORED
    const body = method === DEFLATED ? deflated : file.data
    const crc = crc32(file.data)
    if (file.data.length > MAX_SIZE || offset > MAX_SIZE) throw new Error("A zip without zip64 holds at most 4 GiB")

    const local = Buffer.alloc(LOCAL_SIZE)
    local.writeUInt32LE(LOCAL_SIGNATURE, 0)
    local.writeUInt16LE(VERSION, 4)
    local.writeUInt16LE(UTF8_NAMES, 6)
    local.writeUInt16LE(method, 8)
    local.writeUInt16LE(DOS_TIME, 10)
    local.writeUInt16LE(DOS_DATE, 12)
    local.writeUInt32LE(crc, 14)
    local.writeUInt32LE(body.length, 18)
    local.writeUInt32LE(file.data.length, 22)
    local.writeUInt16LE(name.length, 26)
    local.writeUInt16LE(0, 28)
    locals.push(local, name, body)

    const central = Buffer.alloc(CENTRAL_SIZE)
    central.writeUInt32LE(CENTRAL_SIGNATURE, 0)
    central.writeUInt16LE(VERSION, 4)
    central.writeUInt16LE(VERSION, 6)
    central.writeUInt16LE(UTF8_NAMES, 8)
    central.writeUInt16LE(method, 10)
    central.writeUInt16LE(DOS_TIME, 12)
    central.writeUInt16LE(DOS_DATE, 14)
    central.writeUInt32LE(crc, 16)
    central.writeUInt32LE(body.length, 20)
    central.writeUInt32LE(file.data.length, 24)
    central.writeUInt16LE(name.length, 28)
    // The extra field, the comment, the disk and the attributes are all 0.
    central.writeUInt32LE(offset, 42)
    centrals.push(central, name)

    offset += local.length + name.length + body.length
  }
  const directory = Buffer.concat(centrals)
  if (offset > MAX_SIZE) throw new Error("A zip without zip64 holds at most 4 GiB")
  const end = Buffer.alloc(END_SIZE)
  end.writeUInt32LE(END_SIGNATURE, 0)
  end.writeUInt16LE(files.length, 8)
  end.writeUInt16LE(files.length, 10)
  end.writeUInt32LE(directory.length, 12)
  end.writeUInt32LE(offset, 16)
  return Buffer.concat([...locals, directory, end])
}

export function sha256Hex(data: Buffer): string {
  return createHash("sha256").update(data).digest("hex")
}

// One line in the format of sha256sum: the digest, two spaces, the file name.
export function sha256Line(digest: string, fileName: string): string {
  return `${digest}  ${fileName}\n`
}

export type Release = { zipPath: string; sumPath: string; digest: string }

export function release(outDir: string, distDir: string, version: string): Release {
  const name = `tadoru-console-${version}.zip`
  const data = zip(folderFiles(outDir))
  const digest = sha256Hex(data)
  mkdirSync(distDir, { recursive: true })
  const zipPath = join(distDir, name)
  const sumPath = `${zipPath}.sha256`
  writeFileSync(zipPath, data)
  writeFileSync(sumPath, sha256Line(digest, name))
  return { zipPath, sumPath, digest }
}

if (import.meta.main) {
  const root = resolve(import.meta.dirname, "..")
  const { version } = JSON.parse(readFileSync(join(root, "package.json"), "utf8")) as { version: string }
  const result = release(join(root, "out"), join(root, "dist"), version)
  console.log(`Wrote ${relative(root, result.zipPath)}: sha256 ${result.digest}`)
}
