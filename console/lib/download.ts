// Saves a text that the server gave as a file of the browser: "Download zone
// file" uses it, and the downloads of the blocking lists will too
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
export function downloadText(
  text: string,
  fileName: string,
  world: DownloadWorld = { page: document, urls: URL, later: (run) => setTimeout(run, 0) },
): void {
  const url = world.urls.createObjectURL(new Blob([text], { type: "text/plain" }))
  const link = world.page.createElement("a")
  link.href = url
  link.download = fileName
  link.click()
  world.later(() => world.urls.revokeObjectURL(url))
}
