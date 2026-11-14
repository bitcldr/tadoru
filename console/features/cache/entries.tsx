import { createColumnHelper, tableFeatures, useTable } from "@tanstack/react-table"
import { useId, useMemo } from "react"
import { Trans, useTranslation } from "react-i18next"

import { CodeTip } from "@/components/feedback/code-tip"
import { LabeledRecord } from "@/components/records/labeled-record"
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

// The line that names the validating forwarder whose part of the cache
// holds the name. It says where the answers go, not what the cache holds.
export function ForwardLine({ forward }: { forward: string }) {
  return (
    <p className="text-sm">
      <Trans i18nKey="cache.forward" values={{ name: forward }} components={{ name: <span className="font-mono" /> }} />
    </p>
  )
}

// The tab "Answers": the validating forwarder that keeps the answers of the
// name apart, a denial of a name above, a denial of the whole name with the
// SOA that came with it, the entries of each type and the answers for client
// networks. It shows only the parts that the answer holds, so a denial that
// came with no SOA shows no SOA row.
// `level` is the level of the heading "Answers for client networks": 4 under
// the tabs, below the heading of the name, and 5 under the label of the one
// tab.
export function Answers({ view, level }: { view: CacheView; level: 4 | 5 }) {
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
      {tailored.length > 0 ? <Tailored view={view} level={level} /> : null}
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

// A time left in its two largest units, such as "23 h 56 min" (decision
// 502): the TTL of an entry, of a denial and of an answer for a client
// network, and the time left of a zone cut. A record line keeps its TTL as a
// count of seconds: the same time left, in the form of a line of a zone
// file, and for a stale value the TTL that goes out with it.
function Span({ seconds }: { seconds: number }) {
  const { t } = useTranslation()
  return <>{spanText(seconds, t)}</>
}

// The time to live that is left, and "Stale" in ochre for a value past it.
function Ttl({ ttl, stale }: { ttl: number; stale: boolean }) {
  const { t } = useTranslation()
  return (
    <span className="tabular-nums">
      <Span seconds={ttl} />
      {stale ? <span className="text-ochre ml-2">{t("cache.stale")}</span> : null}
    </span>
  )
}

// The DNSSEC word: Secure in pine, Bogus in crimson, the others plain.
function Validation({ state }: { state: ValidationState }) {
  const { t } = useTranslation()
  const word = validationOf(state)
  return <span className={word.color ? VALIDATION_CLASS[word.color] : undefined}>{t(word.key, word.values)}</span>
}

// The records of an entry. An entry with no records shows the SOA that came
// with the denial, in gray.
function RecordLines({ entry }: { entry: CacheEntry }) {
  const lines = entry.kind === "records" ? (entry.records ?? []) : entry.soa ? [entry.soa] : []
  return <RecordList lines={lines} muted={entry.kind !== "records"} stale={entry.stale} />
}

type RecordListProps = { lines: readonly string[]; muted?: boolean; stale?: boolean }

// Master file lines, one record each, with a label on each part
// (03-design-system.md, "Words"). The cache names no zone, so each name stays
// whole. The TTL of a line is the time to live that is left. A stale value
// goes out with the TTL of a stale answer, so its lines carry that TTL, and
// the tip says so.
function RecordList({ lines, muted = false, stale = false }: RecordListProps) {
  const { t } = useTranslation()
  return (
    <div className={`flex flex-col gap-1 ${muted ? "text-muted-foreground" : ""}`}>
      {lines.map((line, index) => (
        <LabeledRecord
          key={index}
          record={splitRecord(line, null)}
          ttlInfo={stale ? t("cache.staleTtlInfo") : t("cache.ttlInfo")}
        />
      ))}
    </div>
  )
}

// An entry in another part of the cache than the name names that part under
// its kind.
function EntryTable({ view }: { view: CacheView }) {
  const { t } = useTranslation()
  const columns = useMemo(
    () =>
      helper.columns([
        helper.accessor("type", { header: t("cache.type"), cell: (info) => <TypeCode type={info.getValue()} /> }),
        helper.display({
          id: "what",
          header: t("cache.what"),
          cell: ({ row }) => {
            const what = entryWhat(row.original.kind)
            const part = entryPart(row.original, view)
            return (
              <>
                {t(what.key, what.values)}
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
          header: () => <CodeTip info={t("cache.ttlInfo")}>{t("cache.ttl")}</CodeTip>,
          cell: ({ row }) => <Ttl ttl={row.original.ttl} stale={row.original.stale} />,
        }),
        helper.display({
          id: "dnssec",
          header: () => <DnssecTip />,
          cell: ({ row }) => <Validation state={row.original.validation} />,
        }),
        helper.display({
          id: "records",
          header: t("cache.records"),
          cell: ({ row }) => <RecordLines entry={row.original} />,
        }),
      ]),
    [t, view],
  )
  // The server sends one entry per type, so the type names the row.
  const table = useTable({ features, columns, data: view.entries, getRowId: (entry) => entry.type })
  return (
    <div className="overflow-x-auto rounded-lg border">
      <table className="w-full min-w-2xl text-sm" aria-label={view.name}>
        <thead className="text-muted-foreground text-left">
          {table.getHeaderGroups().map((group) => (
            <tr key={group.id} className="h-10 border-b">
              {group.headers.map((header) => (
                <th key={header.id} scope="col" className="px-3 font-normal whitespace-nowrap">
                  <table.FlexRender header={header} />
                </th>
              ))}
            </tr>
          ))}
        </thead>
        <tbody>
          {table.getRowModel().rows.map((row) => (
            <tr key={row.id} className="border-b align-top last:border-b-0">
              {row.getAllCells().map((cell) => (
                <td
                  key={cell.id}
                  className={`px-3 py-2.5 ${cell.column.id === "records" ? "w-full" : "whitespace-nowrap"} ${cell.column.id === "type" ? "font-mono" : ""}`}
                >
                  <table.FlexRender cell={cell} />
                </td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}

// The answers that the server keeps for one client network each. The
// network is absent when the privacy settings keep no client address.
function Tailored({ view, level }: { view: CacheView; level: 4 | 5 }) {
  const { t } = useTranslation()
  return (
    <div className="flex flex-col gap-2">
      {level === 4 ? (
        <h4 className="text-sm font-semibold">{t("cache.tailored")}</h4>
      ) : (
        <h5 className="text-sm font-semibold">{t("cache.tailored")}</h5>
      )}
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

// The tab "Zone cut": the time left of the cut at the name, the servers of
// the zone and their addresses. Where the privacy settings keep no names,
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
