// A value of the query string. `undefined` means "not sent".
export type QueryValue = string | number | boolean | undefined

// Adds the query string to `path`. It leaves out each `undefined` value, and
// encodes the rest in the order of `params`.
export function withQuery(path: string, params: Record<string, QueryValue>): string {
  const parts: string[] = []
  for (const [key, value] of Object.entries(params)) {
    if (value !== undefined) {
      parts.push(`${encodeURIComponent(key)}=${encodeURIComponent(String(value))}`)
    }
  }
  return parts.length === 0 ? path : `${path}?${parts.join("&")}`
}
