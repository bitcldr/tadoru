// One failure of the API, as RFC 9457 describes it. The generated schema
// types do not exist yet, so this type follows the Problem schema of the
// server by hand.
export type Problem = {
  type: string
  title: string
  status: number
  detail?: string
  instance?: string
  setting?: string
  line?: number
}

const PROBLEM_CONTENT_TYPE = "application/problem+json"

// Reads the body of a failed answer. A problem document comes back as it is.
// Any other body becomes a problem of the type about:blank with the HTTP
// status, so the caller always gets one shape.
export async function toProblem(response: Response): Promise<Problem> {
  const contentType = response.headers.get("content-type") ?? ""
  if (contentType.split(";")[0]?.trim().toLowerCase() === PROBLEM_CONTENT_TYPE) {
    const problem = readProblem(await readJson(response))
    if (problem) return problem
  }
  return { type: "about:blank", title: response.statusText, status: response.status }
}

async function readJson(response: Response): Promise<unknown> {
  try {
    return JSON.parse(await response.text())
  } catch {
    return undefined
  }
}

function readProblem(value: unknown): Problem | undefined {
  if (typeof value !== "object" || value === null) return undefined
  const fields = value as Record<string, unknown>
  const { type, title, status } = fields
  if (typeof type !== "string" || typeof title !== "string" || typeof status !== "number") {
    return undefined
  }
  const problem: Problem = { type, title, status }
  if (typeof fields.detail === "string") problem.detail = fields.detail
  if (typeof fields.instance === "string") problem.instance = fields.instance
  if (typeof fields.setting === "string") problem.setting = fields.setting
  if (typeof fields.line === "number") problem.line = fields.line
  return problem
}
