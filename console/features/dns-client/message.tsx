import type { ReactNode } from "react"
import { useTranslation } from "react-i18next"

import { CodeTip } from "@/components/feedback/code-tip"
import { LabeledRecord } from "@/components/records/labeled-record"
import type { DnsClientMessage, DnsClientReply } from "@/lib/api/dns-client"
import { formatCount } from "@/lib/format"
import { textOf } from "@/lib/phrase"
import { AddToZone } from "@/features/dns-client/add-drawer"
import { useSession } from "@/contexts/session"
import { canSomeZone } from "@/lib/session/rights"
import { type EdnsFacts, ednsShown, headerFacts, sectionsOf } from "@/features/dns-client/reply"
import { canAdd } from "@/features/dns-client/zone-pick"

// The message of the reply under the path: the header, EDNS and the four sections.
// The path stays the one bold element, so the message
// is labeled facts and record lines, in the type of the body.
export function AskedMessage({ reply, message }: { reply: DnsClientReply; message: DnsClientMessage }) {
  return (
    <>
      <Header reply={reply} message={message} />
      <Records reply={reply} message={message} />
    </>
  )
}

function Header({ reply, message }: { reply: DnsClientReply; message: DnsClientMessage }) {
  const { t, i18n } = useTranslation()
  const header = headerFacts(message)
  const edns = ednsShown(reply, message)
  return (
    <div className="flex flex-col gap-4 border-t pt-5">
      <h2 className="text-base font-semibold">{t("dnsClient.header.title")}</h2>
      <Facts>
        <Fact label={t("dnsClient.header.id")}>
          <span className="font-mono tabular-nums">{header.id}</span>
        </Fact>
        <Fact label={t("dnsClient.header.opcode")}>
          <CodeTip info={header.opcodeInfo === null ? null : t(header.opcodeInfo)} className="font-mono">
            {header.opcode}
          </CodeTip>
        </Fact>
        <Fact label={t("dnsClient.header.rcode")}>
          <CodeTip info={header.rcodeInfo === null ? null : t(header.rcodeInfo)} className="font-mono">
            {header.rcode}
          </CodeTip>
        </Fact>
      </Facts>
      <Facts>
        <Fact label={t("dnsClient.header.flags")}>
          {header.flags.length === 0 ? (
            t("dnsClient.header.noFlags")
          ) : (
            <span className="inline-flex flex-wrap gap-x-3">
              {header.flags.map((flag) => (
                <CodeTip key={flag.code} info={t(flag.info)} className="font-mono">
                  {flag.code}
                </CodeTip>
              ))}
            </span>
          )}
        </Fact>
      </Facts>
      <Facts label={t("dnsClient.header.counts")}>
        {header.counts.map((count) => (
          <Fact key={count.label.key} label={textOf(count.label, t)}>
            <span className="tabular-nums">{formatCount(count.count, i18n.language)}</span>
          </Fact>
        ))}
      </Facts>
      <h3 className="text-base font-semibold">{t("dnsClient.edns.title")}</h3>
      {edns.kind === "line" ? (
        <p className="text-muted-foreground">{textOf(edns.line, t)}</p>
      ) : (
        <EdnsLines facts={edns.facts} />
      )}
    </div>
  )
}

function EdnsLines({ facts: edns }: { facts: EdnsFacts }) {
  const { t } = useTranslation()
  return (
    <>
      <Facts>
        <Fact label={t("dnsClient.edns.version")}>
          <span className="tabular-nums">{edns.version}</span>
        </Fact>
        <Fact label={t("dnsClient.edns.payloadSize")}>
          <span className="tabular-nums">{t("dnsClient.edns.bytes", { size: edns.payloadSize })}</span>
        </Fact>
        <Fact label={t("dnsClient.edns.dnssecOk")}>{textOf(edns.dnssecOk, t)}</Fact>
      </Facts>
      {edns.errors.length === 0 && edns.options.length === 0 ? null : (
        <ul className="flex flex-col gap-1">
          {edns.errors.map((error, index) => (
            <li key={`error-${index}`} className="flex flex-col">
              <span>{textOf(error.line, t)}</span>
              {error.text === null ? null : (
                // Another server wrote the text, so it alone keeps its own direction.
                <span className="text-muted-foreground text-sm break-words">
                  {t("dnsClient.edns.errorText")} <bdi>{error.text}</bdi>
                </span>
              )}
            </li>
          ))}
          {edns.options.map((option, index) => (
            <li key={`option-${index}`} className="tabular-nums">
              {textOf(option, t)}
            </li>
          ))}
        </ul>
      )}
    </>
  )
}

function Records({ reply, message }: { reply: DnsClientReply; message: DnsClientMessage }) {
  const { t, i18n } = useTranslation()
  const { tooLarge, sections } = sectionsOf(reply)
  // Without a zone that the account can change, the drawer would offer none.
  const adds = canSomeZone(useSession(), "modify")
  const ttlInfo = t("dnsClient.ttlInfo")
  return (
    <div className="flex flex-col gap-4 border-t pt-5">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h2 className="text-base font-semibold">{t("dnsClient.sections.title")}</h2>
        {adds && canAdd(message) ? <AddToZone message={message} /> : null}
      </div>
      {tooLarge ? <p className="text-muted-foreground max-w-prose">{t("dnsClient.sections.tooLarge")}</p> : null}
      {sections.map((section) => (
        <div key={section.title.key} className="flex flex-col gap-2">
          <h3 className="flex gap-2 font-semibold">
            {textOf(section.title, t)}
            <span className="text-muted-foreground font-normal tabular-nums">
              {formatCount(section.rows.length, i18n.language)}
            </span>
          </h3>
          {section.note === null ? null : <p className="text-muted-foreground text-sm">{textOf(section.note, t)}</p>}
          {section.rows.length === 0 ? (
            <p className="text-muted-foreground text-sm">{t("dnsClient.sections.empty")}</p>
          ) : (
            <ul className="flex flex-col gap-2">
              {section.rows.map((row, index) => (
                <li key={index} className="flex min-w-0 flex-col gap-0.5">
                  <LabeledRecord record={row.parts} ttlInfo={ttlInfo} />
                  {row.wireTtl === null ? null : (
                    <span className="text-muted-foreground text-sm">
                      {t("dnsClient.wireTtl", { ttl: row.wireTtl })}
                    </span>
                  )}
                </li>
              ))}
            </ul>
          )}
        </div>
      ))}
    </div>
  )
}

// A row of labeled facts. On a phone, the facts go one under the other. A row with a label names
// its facts, as "Counts" names the four counts.
function Facts({ label, children }: { label?: string; children: ReactNode }) {
  const list = <dl className="flex flex-col gap-x-8 gap-y-1 sm:flex-row sm:flex-wrap">{children}</dl>
  if (label === undefined) return list
  return (
    <div className="flex flex-col gap-1">
      <p className="text-muted-foreground text-sm">{label}</p>
      {list}
    </div>
  )
}

function Fact({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="flex min-w-0 items-baseline gap-2">
      <dt className="text-muted-foreground">{label}</dt>
      <dd className="min-w-0 wrap-anywhere">{children}</dd>
    </div>
  )
}
