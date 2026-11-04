import { createColumnHelper, tableFeatures, useTable } from "@tanstack/react-table"
import { useId, useMemo } from "react"
import { Trans, useTranslation } from "react-i18next"

import { CodeTip } from "@/components/feedback/code-tip"
import { Empty } from "@/components/feedback/states"
import { LabeledRecord } from "@/components/records/labeled-record"
import type { CacheEntry, CacheView, ValidationState } from "@/lib/api/cache"
import { entryPart, entryWhat, ROOT, rootHelp, validationOf, type ValidationWord } from "@/features/cache/view"
import { recordTypeInfoKey } from "@/lib/query-rows"
import { splitRecord } from "@/lib/record-line"

const VALIDATION_CLASS: Readonly<Record<NonNullable<ValidationWord["color"]>, string>> = {
  pine: "text-pine",
  crimson: "text-crimson",
}

const features = tableFeatures({})
const helper = createColumnHelper<typeof features, CacheEntry>()

// What the cache holds at the name: the validating forwarder that keeps its
// answers apart, a denial of the whole name, the entries of each type, the
// answers for client networks and the zone cut. The page shows only the
// parts that the answer holds. The root gets its name in words and a line
// that says what it is. It holds nothing of its own on most servers, so an
// empty root shows no empty box.
export function Entries({ view }: { view: CacheView }) {
  const { t } = useTranslation()
  const { entries, tailored, delegation, does_not_exist: denial, denied_by: deniedBy } = view
  const nothing = entries.length === 0 && tailored.length === 0 && !delegation && !denial && !deniedBy
  const root = view.name === ROOT
  return (
    <section className="flex flex-col gap-4">
      {root ? (
        <div className="flex flex-col gap-1">
          <h2 className="text-lg font-semibold">{t("cache.root")}</h2>
          <p className="text-muted-foreground max-w-prose text-sm">
            <Trans
              i18nKey={rootHelp(view)}
              components={{ dot: <code className="bg-muted text-foreground rounded px-1.5 font-mono" /> }}
            />
          </p>
        </div>
      ) : (
        <h2 className="font-mono text-lg font-semibold break-all">{view.name}</h2>
      )}
      {view.forward ? (
        <p className="text-sm">
          <Trans
            i18nKey="cache.forward"
            values={{ name: view.forward }}
            components={{ name: <span className="font-mono" /> }}
          />
        </p>
      ) : null}
      {deniedBy ? <p className="text-sm">{t("cache.deniedBy", { name: deniedBy })}</p> : null}
      {denial ? (
        <div className="flex flex-col gap-1 rounded-lg border p-4 text-sm">
          <p className="font-medium">{t("cache.doesNotExist")}</p>
          <p className="flex flex-wrap gap-x-4">
            {/* A stale denial goes out with the TTL of a stale answer, so it
                says so, and no label calls it the time left. */}
            {denial.stale ? (
              <span className="text-ochre font-medium tabular-nums">{t("cache.staleSent", { ttl: denial.ttl })}</span>
            ) : (
              <span className="tabular-nums">
                <span className="text-muted-foreground mr-2">
                  <CodeTip info={t("cache.ttlInfo")}>{t("cache.ttl")}</CodeTip>
                </span>
                {t("cache.seconds", { ttl: denial.ttl })}
              </span>
            )}
            <span>
              <span className="text-muted-foreground mr-2">
                <CodeTip info={t("cache.dnssecInfo")}>{t("cache.dnssec")}</CodeTip>
              </span>
              <Validation state={denial.validation} />
            </span>
          </p>
          <div className="flex flex-wrap items-baseline">
            <Label text={t("cache.soa")} />
            <LabeledRecord
              record={splitRecord(denial.soa, null)}
              ttlInfo={denial.stale ? t("cache.staleTtlInfo") : t("cache.ttlInfo")}
              className="text-muted-foreground"
            />
          </div>
        </div>
      ) : null}
      {entries.length > 0 ? <EntryTable view={view} /> : null}
      {tailored.length > 0 ? <Tailored view={view} /> : null}
      {delegation ? <Delegation delegation={delegation} /> : null}
      {nothing && !root ? <Empty title={t("cache.empty")} description={t("cache.emptyHelp")} /> : null}
    </section>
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

// The time to live in seconds, and "Stale" in ochre for a value past it.
function Ttl({ ttl, stale }: { ttl: number; stale: boolean }) {
  const { t } = useTranslation()
  return (
    <span className="tabular-nums">
      {t("cache.seconds", { ttl })}
      {stale ? <span className="text-ochre ml-2 font-medium">{t("cache.stale")}</span> : null}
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
          header: () => <CodeTip info={t("cache.dnssecInfo")}>{t("cache.dnssec")}</CodeTip>,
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
                <th key={header.id} scope="col" className="px-3 font-medium whitespace-nowrap">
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
function Tailored({ view }: { view: CacheView }) {
  const { t } = useTranslation()
  return (
    <div className="flex flex-col gap-2">
      <h3 className="font-semibold">{t("cache.tailored")}</h3>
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
                {t("cache.seconds", { ttl: answer.ttl })}
              </span>
            </p>
            <RecordList lines={answer.records} />
          </li>
        ))}
      </ul>
    </div>
  )
}

// The zone cut at the name: the servers of the zone and their addresses.
function Delegation({ delegation }: { delegation: NonNullable<CacheView["delegation"]> }) {
  const { t } = useTranslation()
  const serversId = useId()
  return (
    <div className="flex flex-col gap-2">
      <h3 className="flex flex-wrap items-baseline gap-x-4 font-semibold">
        {t("cache.delegation")}
        <span className="text-sm font-normal tabular-nums">
          <Label text={t("cache.timeLeft")} />
          {t("cache.seconds", { ttl: delegation.ttl })}
        </span>
      </h3>
      {delegation.failing ? <p className="text-crimson text-sm font-medium">{t("cache.failing")}</p> : null}
      <p id={serversId} className="text-muted-foreground text-sm">
        {t("cache.servers")}
      </p>
      <ul aria-labelledby={serversId} className="flex flex-col divide-y rounded-lg border text-sm">
        {delegation.servers.map((server) => (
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
    </div>
  )
}
