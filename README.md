# cmeta — IP cleanliness & network intelligence CLI

A small, dependency-free command-line client for [ipok.dev](https://ipok.dev) —
IP reputation / cleanliness scoring, VPN & proxy detection, ASN intelligence and
de-identified WHOIS, backed by self-built datasets and multi-region measurement.

```console
$ cmeta ip 1.1.1.1
1.1.1.1  verdict=caution  clean 54 / risk 46  conf 0.83
  AS13335 CLOUDFLARENET · Sydney AU · usage=datacenter · rdns one.one.one.one
$ cmeta me                # your current exit IP, as the internet sees it
$ cmeta asn 15169         # ASN summary: name, type, prefixes, reputation
$ cmeta whois example.com # domain age / NRD level, registrant PII-free
```

## Install

```bash
# macOS / Linux (prebuilt binary)
curl -fsSL https://ipok.dev/install.sh | bash

# or with Go ≥ 1.21
go install github.com/darnelladsence/cyber-meta-cli/cmd/cmeta@latest

# or build from source
git clone https://github.com/darnelladsence/cyber-meta-cli && cd cyber-meta-cli
go build -o cmeta ./cmd/cmeta
```

No API key required. Prefer plain `curl`? The API speaks it natively:

```console
$ curl ipok.dev            # compact JSON profile of your exit IP
$ curl ipok.dev/8.8.8.8    # ...of any IP
$ curl ipok.dev/country    # a single field of your own
```

## Usage

```
cmeta ip <ip>          cleanliness verdict for an IP
cmeta me               your current exit IP, as the internet sees it
cmeta asn <number>     ASN summary: name, type, prefix counts, reputation
cmeta whois <domain>   de-identified WHOIS + domain age / NRD
cmeta version
```

Flags: `--api <base>` (or `$CMETA_API`, default `https://api.ipok.dev`),
`--lang <zh|en>` (evidence language, default follows `$LANG`), `--json`
(raw response), `-q/--quiet` (terse, script-friendly), `--timeout <dur>`,
`--no-color`.

Exit codes: `0` ok · `1` error · `2` whois domain not in corpus.

## Notes

- The client sends `User-Agent: cmeta/<version>` and `X-CM-Client: cli`. The API
  uses this to **exclude CLI traffic from the research/measurement stores** so it
  never pollutes browser-derived datasets. CLI requests are still rate-limited
  per client IP; the client backs off on HTTP 429 (honouring `Retry-After`).
- `cmeta me` reports your **public egress IP** as the server sees it, per
  connected address family (IPv4 or IPv6).
- `cmeta whois` covers domains in our corpus only; unknown domains return
  `found:false` (no live WHOIS fallback in v1).
- The per-signal evidence bullets under `cmeta ip` follow `--lang` / `$LANG`
  (`zh` or `en`), sent to the API as `Accept-Language`.

## Related

- Web tools: [IP check](https://ipok.dev) · [deep check](https://ipok.dev/check) ·
  [DNS leak test](https://ipok.dev/dns-leak) · [AI reachability](https://ipok.dev/ai-reach)
- Datasets (ASN / threat-IOC MMDB):
  [cyber-threat-intelligence](https://github.com/darnelladsence/cyber-threat-intelligence)
  · [downloads & changelog](https://ipok.dev/datasets)

## License

MIT — see [LICENSE](LICENSE). The datasets and API are provided under their own
[terms](https://ipok.dev/datasets#license).
