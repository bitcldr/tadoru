// Writes out/404.html after `vite build`, as a copy of out/index.html. The
// server needs the file in each release, and answers it with 404 for a path
// with a "." in its last part and no file (05-release.md). The copy loads the
// router, which then draws the "not found" page of the console.
import { copyFileSync } from "node:fs"
import { join, resolve } from "node:path"

export function writeNotFound(outDir: string): void {
  copyFileSync(join(outDir, "index.html"), join(outDir, "404.html"))
}

if (import.meta.main) {
  writeNotFound(join(resolve(import.meta.dirname, ".."), "out"))
  console.log("Wrote out/404.html as a copy of out/index.html")
}
