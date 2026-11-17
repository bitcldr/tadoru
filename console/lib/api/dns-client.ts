// POST /api/dns-client: ask one DNS server one question, as an operator or an admin. The answer is
// 200 whatever the server answered, and its outcome says how the query ended. The answer shows
// the host name, the name of the certificate and the path of a DoH server as the user wrote them,
// and a path can hold a token. So a caller keeps the query and the answer in memory alone, as
// docs/07-parity/04-tools.md says under "What the page never keeps". Tests give their own fetch
// as the last parameter.
import { call, type Result } from "./client.ts"
import { askServer } from "./gen/sdk.gen.ts"
import type * as Gen from "./gen/types.gen.ts"

export type DnsClientQuery = Gen.DnsClientQuery
export type DnsClientReply = Gen.DnsClientReply
export type DnsClientMessage = Gen.DnsClientMessage
export type DnsClientRecord = Gen.DnsClientRecord
export type DnsClientAttempt = Gen.DnsClientAttempt
export type DnsClientEdns = Gen.DnsClientEdns
export type DnsClientTransport = Gen.DnsClientTransport

// The client sends the forgery token of the session, as for every change.
export function askDnsServer(
  query: DnsClientQuery,
  signal?: AbortSignal,
  send?: typeof fetch,
): Promise<Result<DnsClientReply>> {
  return call(askServer({ body: query, signal, fetch: send }))
}
