# The published lists this crate is read against

Seven files from three publishers. `../real_lists.rs` reads the four plain ones and
`../adblock_lists.rs` reads the three in Adblock Plus syntax. They are the files the design names,
so a change to one of these formats is a change this crate has to meet.

| File                         | Publisher | Spelling   | Fetched from                                                                |
| ---------------------------- | --------- | ---------- | --------------------------------------------------------------------------- |
| `hagezi-pro.txt`             | HaGeZi    | `*.name`   | `https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/pro.txt`  |
| `hagezi-pro-onlydomains.txt` | HaGeZi    | plain name | the same path with `pro-onlydomains.txt`                                    |
| `oisd-domainswild.txt`       | oisd small | `*.name`  | `https://small.oisd.nl/domainswild`                                         |
| `oisd-domainswild2.txt`      | oisd small | plain name | `https://small.oisd.nl/domainswild2`                                        |
| `oisd-abp.txt`               | oisd small | Adblock    | `https://small.oisd.nl/`                                                    |
| `hagezi-abp.txt`             | HaGeZi    | Adblock    | the HaGeZi path with `adblock/pro.txt`                                      |
| `adguard-dns.txt`            | AdGuard   | Adblock    | `https://filters.adtidy.org/extension/chromium/filters/15.txt`              |

The AdGuard DNS filter is here for its rare shapes rather than for its size: it is the only one of
the seven that holds exceptions, `$badfilter` lines, regular expressions and rules about a URL. Its
sample keeps **every** line that is not a plain block, because a sample of one in two hundred would
hold none of them.

Each header is the publisher's own bytes. Each body is a sample of the published body. The
sample takes every 200th line of the HaGeZi files and every 50th of the oisd files. It adds the
punycode names, the longest name and the name of the most labels. So the count in a header is
the whole file's count and not this file's. That is deliberate. A header is data too, and a
reader that refuses one, or takes a number out of one, must meet the real thing.

One consequence is worth knowing before you point a server at one of these. A body far short of
the count its own header declares is refused by a gate, which is what a download cut short looks
like. So a sample is a fixture and not a source. `blocklist-sources` has a test that relies on
exactly that.

The two spellings of one publisher hold the same rules, and the sample takes the same line
numbers from both. That is what lets `real_lists.rs` compile the pair and compare the two
results.

## Why a sample, and what watches the whole files

The samples are 108 kilobytes together. The four published files are 11 megabytes, which is
four times this whole repository, and every refresh of them adds that again to its history.

A copy of a whole file here answers no question that a sample leaves open. Both are one day of
one list. `.github/workflows/real-lists-scheduled.yml` is what watches the publishers. It
fetches the four files every night and runs the test that reads them whole:

```bash
mkdir -p /tmp/lists
hagezi=https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard
curl -sS --fail -o /tmp/lists/hagezi-pro.txt "$hagezi/pro.txt"
curl -sS --fail -o /tmp/lists/hagezi-pro-onlydomains.txt "$hagezi/pro-onlydomains.txt"
curl -sS --fail -o /tmp/lists/oisd-domainswild.txt https://small.oisd.nl/domainswild
curl -sS --fail -o /tmp/lists/oisd-domainswild2.txt https://small.oisd.nl/domainswild2

ARIADNE_REAL_LISTS=/tmp/lists cargo test -p blocklist --test real_lists -- --ignored --nocapture
```

That test holds the reader to the whole files: nothing invalid, nothing unsupported, a rule
count equal to the number each publisher declares in its own header, and the two spellings of
one list equal to each other.

## Refreshing a sample

Fetch the four files as above, then take the sample from them:

```bash
python3 - <<'EOF'
import pathlib
src = pathlib.Path("/tmp/lists")
out = pathlib.Path("crates/blocklist/tests/lists")
for wild, plain, step in (("hagezi-pro.txt", "hagezi-pro-onlydomains.txt", 200),
                          ("oisd-domainswild.txt", "oisd-domainswild2.txt", 50)):
    parts = {}
    for name in (wild, plain):
        lines = (src / name).read_text(encoding="utf-8").splitlines()
        cut = next(i for i, l in enumerate(lines) if l.strip() and not l.startswith("#"))
        parts[name] = (lines[:cut], lines[cut:])
    body = parts[plain][1]
    keep = set(range(0, len(body), step))
    keep.update([i for i, l in enumerate(body) if "xn--" in l][:8])
    keep.add(max(range(len(body)), key=lambda i: len(body[i])))
    keep.add(max(range(len(body)), key=lambda i: body[i].count(".")))
    order = sorted(keep)
    for name in (wild, plain):
        header, whole = parts[name]
        (out / name).write_text("\n".join(header + [whole[i] for i in order]) + "\n",
                                encoding="utf-8")
EOF
```

Then run `cargo test -p blocklist --test real_lists`. It holds each sample to its own shape as
well as to the reader. A sample holds about a thousand rules, a header that declares tens of
thousands, three punycode names or more, one long name and one deep name. A refresh that writes
a truncated file fails it.

Sampled on 15 September 2026. HaGeZi version `2026.0915.0823.41` declares 224,572 entries, and
oisd small version `202609151217` declares 56,071. Both whole files read with nothing invalid on
that day.
