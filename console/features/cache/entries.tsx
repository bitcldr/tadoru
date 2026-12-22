import { createColumnHelper, tableFeatures, useTable } from "@tanstack/react-table"
import { useId, useMemo } from "react"
import { Trans, useTranslation } from "react-i18next"

import { CodeTip } from "@/components/feedback/code-tip"
import { LabeledRecord } from "@/components/records/labeled-record"
import { type ColumnClass, DataTable } from "@/components/tables/data-table"
import { PhoneLabel } from "@/components/tables/phone-label"
import type { CacheEntry, CacheView, ValidationState } from "@/lib/api/cache"
import { DnssecTip } from "@/features/cache/dnssec-tip"
import { denialSoa, entryPart, entryWhat, spanText, validationOf, type ValidationWord } from "@/features/cache/view"
import { recordTypeInfoKey } from "@/lib/query-rows"
import { splitRecord } from "@/lib/record-line"

const VALIDATION_CLASS: Readonly<Record<NonNullable<ValidationWord["color"]>, string>> = {
  pine: "text-pine",
  crimson: "text-crimson",
}

const features = tableFeatures({})
const helper = createColumnHelper<typeof features, CacheEntry>()

// The class of the cells of each column of the entries. On a phone the cells of an entry stand in a
// line, and the answer goes under them.
const ENTRY_CLASS: Readonly<Record<string, ColumnClass>> = {
  type: { cell: "whitespace-nowrap font-mono" },
  answer: { cell: "w-full max-md:order-last max-md:basis-full" },
  ttl: { cell: "whitespace-nowrap" },
  state: { cell: "whitespace-nowrap" },
  dnssec: { cell: "whitespace-nowrap" },
}

// The line that names the validating forwarder whose part of the cache
// holds the name. It says where the answers go, not what the cache holds.
export function ForwardLine({ forward }: { forward: string }) {
  return (
    <p className="text-sm">
      <Trans i18nKey="cache.forward" values={{ name: forward }} components={{ name: <span className="font-mono" /> }} />
    </p>
  )
}

// The answers at the name: the validating forwarder that keeps the answers of the
// name apart, a denial of a name above, a denial of the whole name with the
// SOA that came with it, the entries of each type and the answers for client
// networks. It shows only the parts that the answer holds, so a denial that
// came with no SOA shows no SOA row.
export function Answers({ view }: { view: CacheView }) {
  const { t } = useTranslation()
  const { entries, tailored, does_not_exist: denial, denied_by: deniedBy } = view
  const soa = denial ? denialSoa(denial) : null
  return (
    <div className="flex flex-col gap-4">
      {view.forward ? <ForwardLine forward={view.forward} /> : null}
      {deniedBy ? <p className="text-sm">{t("cache.deniedBy", { name: deniedBy })}</p> : null}
      {denial ? (
        <div className="flex flex-col gap-1 rounded-lg border p-4 text-sm">
          <p>{t("cache.doesNotExist")}</p>
          <p className="flex flex-wrap gap-x-4">
            {/* A stale denial goes out with the TTL of a stale answer, so it
                says so, and no label calls it the time left. */}
            {denial.stale ? (
              <span className="text-ochre tabular-nums">{t("cache.staleSent", { span: spanText(denial.ttl, t) })}</span>
            ) : (
              <span className="tabular-nums">
                <span className="text-muted-foreground mr-2">
                  <CodeTip info={t("cache.ttlInfo")}>{t("cache.ttl")}</CodeTip>
                </span>
                <Span seconds={denial.ttl} />
              </span>
            )}
            <span>
              <span className="text-muted-foreground mr-2">
                <DnssecTip />
              </span>
              <Validation state={denial.validation} />
            </span>
          </p>
          {soa === null ? null : (
            <div className="flex flex-wrap items-baseline">
              <Label text={t("cache.soa")} />
              <LabeledRecord
                record={splitRecord(soa, null)}
                ttlInfo={denial.stale ? t("cache.staleTtlInfo") : t("cache.ttlInfo")}
                className="text-muted-foreground"
              />
            </div>
          )}
        </div>
      ) : null}
      {entries.length > 0 ? <EntryTable view={view} /> : null}
      {tailored.length > 0 ? <Tailored view={view} /> : null}
    </div>
  )
}

// A record type, such as AAAA, with its plain description where the console
// has one.
function TypeCode({ type }: { type: string }) {
  const { t } = useTranslation()
  const key = recordTypeInfoKey(type)
  return (
    <CodeTip info={key === null ? null : t(key)} className="font-mono">
      {type}
    </CodeTip>
  )
}

// The label of a value outside the table, such as "Time left".
function Label({ text }: { text: string }) {
  return <span className="text-muted-foreground mr-2">{text}</span>
}

// A time left in its two largest units, such as "23 h 56 min": the TTL of an
// entry, of a denial and of an answer for a client network, and the time
// left of a zone cut. A record line keeps its TTL as a count of seconds: the
// same time left, in the form of a line of a zone file, and for a stale
// value the TTL that goes out with it.
function Span({ seconds }: { seconds: number }) {
  const { t } = useTranslation()
  return <>{spanText(seconds, t)}</>
}

// The time left of an entry. The time of a stale entry is over, and the server sends it with the TTL
// of a stale answer.
function Ttl({ ttl, stale }: { ttl: number; stale: boolean }) {
  const { t } = useTranslation()
  if (!stale) {
    return (
      <span className="tabular-nums">
        <Span seconds={ttl} />
      </span>
    )
  }
  return <CodeTip info={t("cache.staleTtlInfo")}>{t("cache.over", { span: spanText(ttl, t) })}</CodeTip>
}

// The state of an entry in one word: Live, Stale in ochre, or Failed in crimson.
function State({ entry }: { entry: CacheEntry }) {
  const { t } = useTranslation()
  if (entry.kind === "failed") return <span className="text-crimson">{t("cache.failed")}</span>
  if (entry.stale) return <span className="text-ochre">{t("cache.stale")}</span>
  return <span className="text-muted-foreground">{t("cache.live")}</span>
}

// The DNSSEC word: Secure in pine, Bogus in crimson, the others plain.
function Validation({ state }: { state: ValidationState }) {
  const { t } = useTranslation()
  const word = validationOf(state)
  return <span className={word.color ? VALIDATION_CLASS[word.color] : undefined}>{t(word.key, word.values)}</span>
}

// What an entry answers: the data of each record, one line each, because the page names the owner and
// the row names the type. An entry with no records says so, and its tip holds the SOA that came with
// the answer.
function Answer({ entry }: { entry: CacheEntry }) {
  const { t } = useTranslation()
  if (entry.kind === "records") {
    return (
      <ul className="flex flex-col gap-1 font-mono">
        {(entry.records ?? []).map((line, index) => (
          <li key={index} className="wrap-anywhere">
            {splitRecord(line, null).data}
          </li>
        ))}
      </ul>
    )
  }
  const what = entryWhat(entry.kind)
  const words = t(what.key, what.values)
  return (
    <span className="text-muted-foreground">
      {entry.soa ? <CodeTip info={t("cache.soaInfo", { soa: entry.soa })}>{words}</CodeTip> : words}
    </span>
  )
}

type RecordListProps = { lines: readonly string[] }

// The records of an answer for a client network as master file lines, with a label on each part. The
// cache names no zone, so each name stays whole. The TTL of a line is the time to live that is left.
function RecordList({ lines }: RecordListProps) {
  const { t } = useTranslation()
  return (
    <div className="flex flex-col gap-1">
      {lines.map((line, index) => (
        <LabeledRecord key={index} record={splitRecord(line, null)} ttlInfo={t("cache.ttlInfo")} />
      ))}
    </div>
  )
}

// An entry in another part of the cache than the name names that part under
// its answer.
function EntryTable({ view }: { view: CacheView }) {
  const { t } = useTranslation()
  const columns = useMemo(
    () =>
      helper.columns([
        helper.accessor("type", { header: t("cache.type"), cell: (info) => <TypeCode type={info.getValue()} /> }),
        helper.display({
          id: "answer",
          header: t("cache.answer"),
          cell: ({ row }) => {
            const part = entryPart(row.original, view)
            return (
              <>
                <Answer entry={row.original} />
                {part ? (
                  <span className="text-muted-foreground block text-xs">
                    {part.kind === "forward" ? (
                      <Trans
                        i18nKey="cache.entryForward"
                        values={{ name: part.name }}
                        components={{ name: <span className="font-mono" /> }}
                      />
                    ) : (
                      t("cache.entryMain")
                    )}
                  </span>
                ) : null}
              </>
            )
          },
        }),
        helper.display({
          id: "ttl",
          header: () => <CodeTip info={t("cache.ttlInfo")}>{t("cache.timeLeft")}</CodeTip>,
          cell: ({ row }) => (
            <>
              <PhoneLabel text={t("cache.timeLeft")} info={t("cache.ttlInfo")} />
              <Ttl ttl={row.original.ttl} stale={row.original.stale} />
            </>
          ),
        }),
        helper.display({
          id: "state",
          header: t("cache.state"),
          cell: ({ row }) => <State entry={row.original} />,
        }),
        helper.display({
          id: "dnssec",
          header: () => <DnssecTip />,
          cell: ({ row }) => (
            <>
              <span className="text-muted-foreground mr-1 md:hidden">
                <DnssecTip />
              </span>
              <Validation state={row.original.validation} />
            </>
          ),
        }),
      ]),
    [t, view],
  )
  // The server sends one entry per type, so the type names the row.
  const table = useTable({ features, columns, data: view.entries, getRowId: (entry) => entry.type })
  return (
    <DataTable
      table={table}
      label={view.name}
      phone="stack"
      columns={ENTRY_CLASS}
      rowHeader="type"
      box="overflow-x-auto rounded-lg border"
      rowClass="align-top max-md:flex-wrap max-md:gap-x-4 max-md:gap-y-1"
    />
  )
}

// The answers that the server keeps for one client network each. The
// network is absent when the privacy settings keep no client address.
function Tailored({ view }: { view: CacheView }) {
  const { t } = useTranslation()
  return (
    <div className="flex flex-col gap-2">
      <h4 className="text-sm font-semibold">{t("cache.tailored")}</h4>
      <ul className="flex flex-col divide-y rounded-lg border text-sm">
        {view.tailored.map((answer, index) => (
          <li key={index} className="flex flex-col gap-1 px-3 py-2.5">
            <p className="flex flex-wrap gap-x-4">
              <span>
                <Label text={t("cache.network")} />
                {answer.network ? (
                  <span className="font-mono">{answer.network}</span>
                ) : (
                  <span className="text-muted-foreground">{t("cache.hidden")}</span>
                )}
              </span>
              <span>
                <Label text={t("cache.type")} />
                <TypeCode type={answer.type} />
              </span>
              <span className="tabular-nums">
                <span className="text-muted-foreground mr-2">
                  <CodeTip info={t("cache.ttlInfo")}>{t("cache.ttl")}</CodeTip>
                </span>
                <Span seconds={answer.ttl} />
              </span>
            </p>
            <RecordList lines={answer.records} />
          </li>
        ))}
      </ul>
    </div>
  )
}

type DelegationProps = {
  delegation: NonNullable<CacheView["delegation"]>
  // The privacy settings keep no names, so the server lists no server.
  namesHidden: boolean
}

// The servers of the zone at the name: the time left of the cut, and each server
// with its addresses. Where the privacy settings keep no names,
// the servers say so in place of an empty list.
export function Delegation({ delegation, namesHidden }: DelegationProps) {
  const { t } = useTranslation()
  return (
    <div className="flex flex-col gap-2">
      <p className="text-sm tabular-nums">
        <Label text={t("cache.timeLeft")} />
        <Span seconds={delegation.ttl} />
      </p>
      {delegation.failing ? <p className="text-crimson text-sm">{t("cache.failing")}</p> : null}
      {namesHidden ? (
        <p className="text-sm">
          <Label text={t("cache.servers")} />
          {t("cache.hidden")}
        </p>
      ) : (
        <ServerList servers={delegation.servers} />
      )}
    </div>
  )
}

function ServerList({ servers }: { servers: NonNullable<CacheView["delegation"]>["servers"] }) {
  const { t } = useTranslation()
  const serversId = useId()
  return (
    <>
      <p id={serversId} className="text-muted-foreground text-sm">
        {t("cache.servers")}
      </p>
      <ul aria-labelledby={serversId} className="flex flex-col divide-y rounded-lg border text-sm">
        {servers.map((server) => (
          <li key={server.name} className="flex flex-wrap gap-x-4 px-3 py-2.5">
            <span className="font-mono">{server.name}</span>
            {server.addresses.length === 0 ? null : (
              <span className="break-all">
                <Label text={t("cache.addresses")} />
                <span className="text-muted-foreground font-mono">{server.addresses.join(" ")}</span>
              </span>
            )}
          </li>
        ))}
      </ul>
    </>
  )
}
