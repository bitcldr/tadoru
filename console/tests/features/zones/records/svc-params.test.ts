import assert from "node:assert/strict"
import { test } from "node:test"

import {
  emptyForm,
  formData,
  formErrors,
  formOf,
  type SvcbForm,
} from "../../../../features/zones/records/record-forms.ts"
import { sameData } from "../../../../features/zones/records/records-draft.ts"
import { dataWords } from "../../../../features/zones/records/record-text.ts"
import {
  aliasParams,
  nextRow,
  paramErrors,
  paramNotes,
  paramsData,
  paramsOf,
  type SvcKey,
  type SvcParam,
  withKey,
} from "../../../../features/zones/records/svc-params.ts"
import { serverIpv6 } from "../../../../features/zones/records/value-checks.ts"

const APEX = "home.arpa."

const svcb = (priority: string, params: SvcParam[], target = "svc"): SvcbForm => ({
  type: "SVCB",
  priority,
  target,
  params,
})

// The key of the error of each field, by its path.
const keys = (errors: ReturnType<typeof paramErrors>) =>
  Object.fromEntries(Object.entries(errors).map(([path, phrase]) => [path, phrase?.key]))

test("SVCB and HTTPS start at priority 1 with no parameters", () => {
  assert.deepEqual(emptyForm("SVCB"), { type: "SVCB", priority: "1", target: "", params: [] })
  assert.deepEqual(emptyForm("HTTPS"), { type: "HTTPS", priority: "1", target: "", params: [] })
})

test("the line writes the parameters in the order of their keys, and mandatory by number", () => {
  const form = svcb("1", [
    { key: "port", value: " 8443 " },
    { key: "alpn", value: " h3, h2 " },
    { key: "mandatory", value: "port, alpn" },
    { key: "no-default-alpn", value: "left over" },
  ])
  assert.equal(formData(form, APEX), "1 svc.home.arpa. mandatory=alpn,port alpn=h3,h2 no-default-alpn port=8443")
  // A key number names the same key, and the server writes it by name.
  assert.equal(formData(svcb("1", [{ key: "mandatory", value: "key3" }]), APEX), "1 svc.home.arpa. mandatory=port")
  assert.equal(formData({ ...svcb("1", []), type: "HTTPS", target: "." }, APEX), "1 .")
})

test("each line that the server writes reads into the fields and back, byte for byte", () => {
  for (const [type, data] of [
    // From "The types you can write" of manual/server/zones.md of the server.
    ["SVCB", "1 svc.example.com. alpn=h2 port=8443"],
    ["HTTPS", "1 . alpn=h3,h2 no-default-alpn port=8443"],
    ["HTTPS", "1 . mandatory=alpn,port alpn=h2 port=443"],
    ["HTTPS", "0 cdn.example.net."],
    // Every character that a protocol holds bare.
    ["HTTPS", "1 . alpn=a=b,x/y.z,~!#$%&'*+-:<>?@[]^_{|}"],
    // An alias need not hold the keys that mandatory names.
    ["SVCB", "0 home.arpa. mandatory=key65000 alpn=dot"],
    // RFC 9460 figures 5, 7 and 9, as the server writes them back.
    ["SVCB", '1 foo.example.com. key667="hello"'],
    ["SVCB", "1 foo.example.com. ipv6hint=2001:db8::1,2001:db8::53:1"],
    ["SVCB", "16 foo.example.org. mandatory=alpn,ipv4hint alpn=h2,h3-19 ipv4hint=192.0.2.1"],
    ["HTTPS", "1 . alpn=h3,h2 ipv4hint=192.0.2.1,192.0.2.2 ech=AEj+DQ== ipv6hint=::ffff:192.0.2.1"],
    // dohpath and another key, which the server writes in quotes.
    ["SVCB", '1 dns.example.net. alpn=h2 dohpath="/dns-query{?dns}"'],
    ["SVCB", '1 . dohpath="/caf\\195\\169{?dns}" key8 key65534="a\\"b\\\\c"'],
    ["HTTPS", "1 . mandatory=ipv6hint,key65000 ipv6hint=2001:db8::1 key65000"],
    ["HTTPS", "1 . ech="],
  ] as const) {
    const form = formOf(type, data, APEX)
    assert.notEqual(form, null, data)
    if (form === null) continue
    assert.equal(formData(form, APEX), data, data)
    assert.deepEqual(formErrors(form), {}, data)
  }
  assert.deepEqual(formOf("SVCB", "1 www.home.arpa. alpn=h2", APEX), svcb("1", [{ key: "alpn", value: "h2" }], "www"))
})

test("a record that the fields cannot hold opens as text", () => {
  for (const data of [
    // A key with a name, by its number, a key past 65534, and a key with a
    // leading zero.
    "1 . key1=h2",
    "1 . key7",
    "1 . key65535",
    "1 . key080",
    // A value that is not UTF-8 text, a quoted value that the server writes
    // bare, and a quoted value with no space after it.
    '1 . key667="hello\\210qoo"',
    '1 . ipv4hint="192.0.2.1"',
    '1 . dohpath="/q{?dns}"alpn=h2',
    // A control or invisible character, which a text box cannot hold: a tab,
    // a line end and a zero-width space.
    '1 . dohpath="/q{?dns}\\009"',
    '1 . key65000="a\\013b"',
    '1 . key65000="a\\226\\128\\139b"',
    // A key with no value where it needs one.
    "1 . ech",
    // A protocol that the server writes in quotes: an escaped comma or
    // backslash, and a byte outside ASCII.
    '1 . alpn="f\\\\\\\\oo\\\\,bar,h2"',
    '1 . alpn="caf\\195\\169"',
    // An escape, a comment and a quoted word, which only typed text holds.
    "1 . port=84\\053",
    "1 . alpn=h2;x",
    // A protocol outside ASCII, which the server writes in quotes.
    "1 . alpn=café",
    '1 . "alpn=h2"',
    // A key with no value where it needs one, and a value where it has none.
    "1 . alpn",
    "1 . no-default-alpn=",
    "70000 . alpn=h2",
    "1 svc alpn=h2",
    "1",
  ]) {
    assert.equal(formOf("HTTPS", data, APEX), null, data)
  }
})

test("each key stands once, and each value has the format of its key", () => {
  assert.deepEqual(
    keys(
      paramErrors("1", [
        { key: "alpn", value: "h2" },
        { key: "alpn", value: "h3" },
        { key: "port", value: "65536" },
      ]),
    ),
    { "params.1.key": "zones.fields.keyTwice", "params.2.value": "zones.fields.number" },
  )
  const one = (key: SvcKey, value: string) =>
    keys(
      paramErrors("1", [
        { key, value },
        { key: key === "alpn" ? "port" : "alpn", value: key === "alpn" ? "443" : "h2" },
      ]),
    )["params.0.value"]
  assert.equal(one("alpn", ""), "zones.fields.empty")
  assert.equal(one("alpn", "h2,,h3"), "zones.fields.alpnBad")
  // The server takes these in quotes, so the browser does too.
  assert.equal(one("alpn", 'h"2, h 2'), undefined)
  assert.equal(one("alpn", "h(2;x\\"), undefined)
  assert.equal(one("alpn", "é".repeat(127)), undefined)
  assert.equal(one("alpn", "é".repeat(128)), "zones.fields.alpnBad")
  assert.equal(one("alpn", "a".repeat(256)), "zones.fields.alpnBad")
  assert.equal(one("alpn", `${"a".repeat(255)}, h2`), undefined)
  assert.equal(one("port", "0"), undefined)
  assert.equal(one("port", "8\\443"), "zones.fields.number")
  assert.equal(one("mandatory", "alpn"), undefined)
  assert.equal(one("mandatory", "alpn,ech"), "zones.fields.mandatoryRow")
  assert.equal(one("mandatory", "alpn,foo"), "zones.fields.mandatoryBad")
  assert.equal(one("mandatory", "key01"), "zones.fields.mandatoryBad")
  assert.equal(one("mandatory", "key65536"), "zones.fields.mandatoryBad")
  assert.equal(one("mandatory", "alpn,mandatory"), "zones.fields.mandatorySelf")
  assert.equal(one("mandatory", "key0"), "zones.fields.mandatorySelf")
  assert.equal(one("mandatory", "alpn,key1"), "zones.fields.mandatoryTwice")
  assert.deepEqual(paramErrors("1", [{ key: "mandatory", value: "alpn, alpn" }])["params.0.value"], {
    key: "zones.fields.mandatoryTwice",
    values: { key: "alpn" },
  })
})

test("a service needs the keys that mandatory names, and alpn beside no-default-alpn", () => {
  const params: SvcParam[] = [
    { key: "mandatory", value: "port" },
    { key: "no-default-alpn", value: "" },
  ]
  assert.deepEqual(keys(paramErrors("1", params)), {
    "params.0.value": "zones.fields.mandatoryRow",
    "params.1.key": "zones.fields.noAlpn",
  })
  assert.deepEqual(paramErrors("1", params)["params.0.value"]?.values, { key: "port" })
  const whole: SvcParam[] = [...params, { key: "port", value: "443" }, { key: "alpn", value: "h2" }]
  assert.deepEqual(paramErrors("1", whole), {})
})

test("an alias with parameters has the note and no error of a service", () => {
  const params: SvcParam[] = [
    { key: "mandatory", value: "port" },
    { key: "no-default-alpn", value: "" },
  ]
  assert.deepEqual(paramErrors("0", params), {})
  assert.equal(aliasParams("0", params), true)
  assert.equal(aliasParams(" 0 ", params), true)
  assert.equal(aliasParams("1", params), false)
  assert.equal(aliasParams("0", []), false)
  assert.equal(aliasParams("", params), false)
  // The format of mandatory holds in an alias too.
  assert.deepEqual(keys(paramErrors("0", [{ key: "mandatory", value: "mandatory" }])), {
    "params.0.value": "zones.fields.mandatorySelf",
  })
  assert.deepEqual(keys(formErrors(svcb("0", params, ""))), { target: "zones.fields.empty" })
})

test("a new row takes the first key that no row holds, then another key", () => {
  assert.deepEqual(nextRow([]), { key: "alpn", value: "" })
  assert.deepEqual(nextRow([{ key: "alpn", value: "h2" }]), { key: "port", value: "" })
  const order: SvcKey[] = ["alpn", "port", "no-default-alpn", "mandatory", "ipv4hint", "ipv6hint", "ech", "dohpath"]
  const all = order.map((key): SvcParam => ({ key, value: "" }))
  assert.equal(nextRow(all.slice(0, 3)).key, "mandatory")
  assert.equal(nextRow(all.slice(0, 7)).key, "dohpath")
  assert.deepEqual(nextRow(all), { key: "another", number: "", value: "" })
  // A change of key keeps the value, and the number of another key.
  const another: SvcParam = { key: "another", number: "65000", value: "x" }
  assert.deepEqual(withKey(another, "another"), another)
  assert.deepEqual(withKey(another, "ech"), { key: "ech", value: "x" })
  assert.deepEqual(withKey({ key: "ech", value: "x" }, "another"), { key: "another", number: "", value: "x" })
})

test("a protocol that cannot stand bare puts the list in quotes, as the server writes it", () => {
  const alpn = (value: string) => paramsData([{ key: "alpn", value }])
  assert.deepEqual(alpn(" h3, h2 "), ["alpn=h3,h2"])
  // The list escapes the backslash, and the quotes escape it once more.
  assert.deepEqual(alpn("h\\2, h2"), ['alpn="h\\\\\\\\2,h2"'])
  assert.deepEqual(alpn('a"b,c d;(e)'), ['alpn="a\\"b,c d;(e)"'])
  assert.deepEqual(alpn("café"), ['alpn="caf\\195\\169"'])
  // A port that reads loses its leading zeros, and one that does not stays.
  assert.deepEqual(paramsData([{ key: "port", value: " 08443 " }]), ["port=8443"])
  assert.deepEqual(paramsData([{ key: "port", value: "x1" }]), ["port=x1"])
})

test("the rows read only a list of alpn that stands bare", () => {
  const rows = (data: string) => {
    const words = dataWords(data)
    return words === null ? null : paramsOf(words)
  }
  assert.deepEqual(rows("alpn=h2,,h3 port=443"), [
    { key: "alpn", value: "h2,,h3" },
    { key: "port", value: "443" },
  ])
  assert.equal(rows("alpn=café"), null)
  assert.equal(rows(`alpn=${"a".repeat(256)}`), null)
  assert.equal(rows('alpn="h2"'), null)
})

test("the target compares without regard to case, and the parameters as written", () => {
  assert.ok(sameData("HTTPS", "1 SVC.Home.Arpa. alpn=h2", "1 svc.home.arpa. alpn=h2"))
  assert.ok(sameData("SVCB", "1 svc.home.arpa. alpn=h2", "1 Svc.home.arpa. alpn=h2"))
  assert.ok(!sameData("HTTPS", "1 svc.home.arpa. alpn=H2", "1 svc.home.arpa. alpn=h2"))
  const form = formOf("HTTPS", "1 SVC.Home.Arpa. alpn=h2", APEX)
  assert.notEqual(form, null)
  if (form !== null) assert.ok(sameData("HTTPS", formData(form, APEX), "1 SVC.Home.Arpa. alpn=h2"))
})

test("the address hints, ech, dohpath and another key write as the server writes them", () => {
  assert.deepEqual(
    paramsData([
      { key: "another", number: " 65000 ", value: "café" },
      { key: "another", number: "9", value: "" },
      { key: "dohpath", value: '/q"{?dns}' },
      { key: "ipv6hint", value: " 2001:DB8:0::1 , ::FFFF:C000:201 " },
      { key: "ech", value: " AEj+DQ== " },
      { key: "ipv4hint", value: " 192.0.2.1 , 192.0.2.2 " },
    ]),
    [
      "ipv4hint=192.0.2.1,192.0.2.2",
      "ech=AEj+DQ==",
      "ipv6hint=2001:db8::1,::ffff:192.0.2.1",
      'dohpath="/q\\"{?dns}"',
      "key9",
      'key65000="caf\\195\\169"',
    ],
  )
  // RFC 9460 figure 8: an IPv4 address inside an IPv6 address that is not
  // IPv4-mapped is written in hex.
  assert.equal(serverIpv6("2001:db8:122:344::192.0.2.33"), "2001:db8:122:344::c000:221")
  assert.equal(serverIpv6("::ffff:0:0"), "::ffff:0.0.0.0")
  assert.equal(serverIpv6("::1"), "::1")
  assert.equal(serverIpv6("fe80::1%eth0"), null)
})

test("the address hints, ech and dohpath have the format of their key", () => {
  const one = (key: SvcKey, value: string) => keys(paramErrors("1", [{ key, value }]))["params.0.value"]
  assert.equal(one("ipv4hint", "192.0.2.1, 192.0.2.2"), undefined)
  assert.equal(one("ipv4hint", ""), "zones.fields.empty")
  assert.equal(one("ipv4hint", "192.0.2.1,"), "zones.fields.ipv4hintBad")
  assert.equal(one("ipv4hint", "192.0.2.01"), "zones.fields.ipv4hintBad")
  assert.equal(one("ipv4hint", "2001:db8::1"), "zones.fields.ipv4hintBad")
  assert.equal(one("ipv6hint", "2001:db8::1, ::ffff:192.0.2.1"), undefined)
  assert.equal(one("ipv6hint", "2001:db8::1,192.0.2.1"), "zones.fields.ipv6hintBad")
  assert.equal(one("ipv6hint", "[2001:db8::1]"), "zones.fields.ipv6hintBad")
  // The server takes an empty ech, and reads the rest as base64.
  assert.equal(one("ech", ""), undefined)
  assert.equal(one("ech", "AEj+DQ=="), undefined)
  assert.equal(one("ech", "AEj"), "zones.fields.base64Bad")
  assert.equal(one("ech", "Zh=="), "zones.fields.base64Pad")
  for (const path of ["/dns-query{?dns}", "/q{?ct,dns:5}", "/q{+dns*}", "/q{dns}x", "/{a}{#dns}"]) {
    assert.equal(one("dohpath", path), undefined, path)
  }
  for (const [path, error] of [
    ["", "empty"],
    ["dns-query{?dns}", "dohpathSlash"],
    [" /q{?dns}", "dohpathSlash"],
    ["/q{?dns", "dohpathBrace"],
    ["/q}{?dns}", "dohpathBrace"],
    ["/q{{?dns}}", "dohpathBrace"],
    ["/q?dns", "dohpathDns"],
    ["/q{?name}", "dohpathDns"],
    ["/q{?dnsx}", "dohpathDns"],
    ["/q{??dns}", "dohpathDns"],
  ]) {
    assert.equal(one("dohpath", path ?? ""), `zones.fields.${error}`, String(path))
  }
})

test("another key takes a number from 8 to 65534, once, and any value", () => {
  const another = (number: string, value = ""): SvcParam => ({ key: "another", number, value })
  for (const number of ["", "x", "7", "65535", "1e4"]) {
    assert.deepEqual(paramErrors("1", [another(number)]), {
      "params.0.number": { key: "zones.fields.number", values: { min: 8, max: 65534 } },
    })
  }
  assert.deepEqual(paramErrors("1", [another("8", 'a "b"'), another(" 65534 ")]), {})
  assert.deepEqual(keys(paramErrors("1", [another("65000"), another("065000")])), {
    "params.1.number": "zones.fields.keyTwice",
  })
  // mandatory can name another key, which a service then needs in a row.
  const mandatory: SvcParam = { key: "mandatory", value: "key65000, ech" }
  assert.deepEqual(paramErrors("1", [mandatory, another("65000"), { key: "ech", value: "" }]), {})
  assert.deepEqual(paramErrors("1", [mandatory, { key: "ech", value: "" }])["params.0.value"], {
    key: "zones.fields.mandatoryRow",
    values: { key: "key65000" },
  })
})

test("the rows read dohpath and another key in quotes, with their escapes", () => {
  const rows = (data: string) => {
    const words = dataWords(data, true)
    return words === null ? null : paramsOf(words)
  }
  assert.deepEqual(rows('dohpath="/a b;(c){?dns}" key65000="x\\"y" key8 key9=z'), [
    { key: "dohpath", value: "/a b;(c){?dns}" },
    { key: "another", number: "65000", value: 'x"y' },
    { key: "another", number: "8", value: "" },
    { key: "another", number: "9", value: "z" },
  ])
  assert.deepEqual(rows("dohpath=/q{?dns}"), [{ key: "dohpath", value: "/q{?dns}" }])
  // Without the reading of SVCB and HTTPS, a key and a quoted value do not read.
  assert.equal(dataWords('dohpath="/q{?dns}"'), null)
  assert.equal(rows('key9\\="x"'), null)
  // An escaped quote makes no pair, and the bare part before a quote keeps
  // the rule of a plain word.
  assert.equal(rows('key9=a\\"b'), null)
  assert.equal(rows('dohpath=/q\\"{?dns}'), null)
  assert.equal(rows('key9=a;="x"'), null)
  assert.ok(sameData("HTTPS", '1 SVC.home.arpa. dohpath="/q{?dns}"', '1 svc.home.arpa. dohpath="/q{?dns}"'))
})

test("an empty ech has a note and no error, because the server takes it", () => {
  const empty: SvcParam[] = [
    { key: "alpn", value: "h2" },
    { key: "ech", value: " " },
  ]
  assert.deepEqual(paramErrors("1", empty), {})
  assert.deepEqual(keys(paramNotes(empty)), { "params.1.value": "zones.fields.echEmpty" })
  assert.deepEqual(paramNotes([{ key: "ech", value: "AEj+DQ==" }]), {})
  assert.deepEqual(paramNotes([{ key: "alpn", value: "" }]), {})
})
