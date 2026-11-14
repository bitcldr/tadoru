// Saves a text or the bytes that the server gave as a file of the browser:
// "Download zone file" and "Download the file" of a blocklist use it
// (ADR-048.3). The text goes through a Blob and an object URL, and the
// browser downloads the link by itself. So the policy of the server
// (default-src 'self') does not meet it, and the text stays out of the cache.

// The parts of the page and of `URL` that the save uses. A test gives its own.
export type DownloadWorld = {
  page: { createElement(tag: "a"): { href: string; download: string; click(): void } }
  urls: Pick<typeof URL, "createObjectURL" | "revokeObjectURL">
  // Runs the release of the object URL after the click.
  later: (run: () => void) => void
}

// Saves `text` under `fileName`, as plain text. The default world is the
// browser, read at the call, so Node can load this file.
export function downloadText(text: string, fileName: string, world?: DownloadWorld): void {
  downloadBlob(new Blob([text], { type: "text/plain" }), fileName, world)
}

// Saves the bytes of `blob` under `fileName` as they are, such as a list file
// that is not UTF-8.
export function downloadBlob(
  blob: Blob,
  fileName: string,
  world: DownloadWorld = { page: document, urls: URL, later: (run) => setTimeout(run, 0) },
): void {
  const url = world.urls.createObjectURL(blob)
  const link = world.page.createElement("a")
  link.href = url
  link.download = fileName
  link.click()
  world.later(() => world.urls.revokeObjectURL(url))
}
