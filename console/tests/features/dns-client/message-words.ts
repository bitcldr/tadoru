// The words of the message of a reply that message.tsx of the DNS client names itself. The
// helpers of features/dns-client/reply.ts give every other word of the message. message.test.tsx
// holds that the view shows each of these, and words.test.ts that each row of the message in the
// table of words is one of these or a key that the helpers give.
export const MESSAGE_WORDS: readonly string[] = [
  "dnsClient.header.title",
  "dnsClient.header.id",
  "dnsClient.header.opcode",
  "dnsClient.header.rcode",
  "dnsClient.header.flags",
  "dnsClient.header.noFlags",
  "dnsClient.header.counts",
  "dnsClient.edns.title",
  "dnsClient.edns.version",
  "dnsClient.edns.payloadSize",
  "dnsClient.edns.bytes",
  "dnsClient.edns.dnssecOk",
  "dnsClient.edns.errorText",
  "dnsClient.sections.title",
  "dnsClient.sections.empty",
  "dnsClient.sections.tooLarge",
  "dnsClient.ttlInfo",
  "dnsClient.wireTtl",
]

// The rows of the table of words for the message of a reply: the header, EDNS and the sections.
export const MESSAGE_KEY = /^dnsClient\.(header|edns|sections)\.|^dnsClient\.(ttlInfo|wireTtl)$/
