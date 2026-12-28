import { useInfo } from "@/hooks/use-info"

// The name of the node from GET /api/info, or null before the answer and
// when the server gives none, or when the account cannot view the node. A save of node.toml marks the info query stale
// (afterChange of lib/api/keys.ts), so a new name from the This node page
// shows at once. The version line of the sidebar reads the same query. A
// failed read keeps the last answer.
export function useNodeName(): string | null {
  const info = useInfo()
  return info.data?.node ?? null
}
