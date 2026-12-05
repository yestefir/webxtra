# Traffic inspection

## Request flow

A request passes the size and method limits first, then the client policies
(IP filter, reputation, crawler verification, rate limit, browser challenge),
then rule inspection, and only then reaches the upstream. A request and its
response are evaluated against the same rule version.

Allowed IP addresses skip IP reputation, crawler policy, rate limiting and the
challenge. Rules, body inspection, WebSocket inspection and response inspection
still apply to them.

## Protocol checks

- Over HTTP/1.1 only a single `Transfer-Encoding: chunked` is accepted. Other
  coding chains and trailer fields get `400`.
- HTTP/1.1 requires exactly one valid `Host` header. Over HTTP/2 a `Host`
  header, if present, must match `:authority`.
- Bodies without a declared length get `413`.
- Nested percent encoding, paths that normalize into traversal or separators,
  segments ending in a dot or ASCII space, and paths containing a semicolon are
  never forwarded. This keeps Windows upstream normalization from bypassing path
  policy.
- With `sites[].allowed_paths`, only matching canonical paths reach the
  upstream; others get `404`. Health and readiness endpoints are unaffected.
- Methods outside `sites[].allowed_methods` are blocked. Monitor mode records
  and forwards them.

## Client address

For peers listed in `trusted_proxies`, repeated `X-Forwarded-For` fields are
joined into one chain and resolved from right to left, at most 32 hops. A chain
without a client address within 32 hops is rejected. For direct peers in
`cloudflare_proxies`, a single valid `CF-Connecting-IP` takes priority;
duplicated values are ignored. A trusted intermediate proxy may forward that
header only when the chain yields no untrusted client address.

Proxy networks cannot cover the whole IPv4 or IPv6 space. Trusted proxies must
remove forwarding headers sent by clients and generate their own.
`X-Forwarded-Proto` from a trusted peer must be a single `http` or `https`
value; a proxy that terminates TLS must overwrite it. Invalid values get `400`.

IP lists accept addresses and CIDR ranges. IPv6 rate buckets are kept per /64.
See [what the upstream receives](api/upstream-integration.md#request-headers).

## Request body limits

The limit is chosen in this order: normal, `Next-Action`, multipart, chunk
upload. Sites can override body and concurrency limits.

## What is inspected

Version 1 rules apply to the User-Agent, path, query, headers and textual
bodies.

| Input | Handling |
|---|---|
| JSON | Strings are unescaped. UTF-16 and UTF-32 are recognized by BOM or byte order and converted |
| XML | Built-in and numeric character references are normalized. DTDs and unknown entities are rejected in block mode |
| URL-encoded forms | Inspected completely within `request_inspection_bytes` |
| Base64 | Valid standard and URL-safe content, including CR/LF line breaks, is decoded in bounded windows; percent encoding inside it is inspected too |
| HTML references | XSS rules decode numeric and named character references in a scanning copy, which exposes hidden `javascript:` schemes |
| gzip, deflate, Brotli, zstd | Decompressed within the inspection budget. Clean requests are forwarded with the original compressed bytes. Corrupt data gets `400`, data over the budget `413`, other encodings `415` |
| Multipart | Fully buffered; field names, file names, text fields and file bytes are scanned, files are forwarded unchanged. Quoted-printable parts are decoded; JSON and XML parts are normalized. Up to two nested MIME levels and 128 parts. Duplicate type headers and unsupported part encodings are rejected. Over budget: `413` |
| ZIP | `application/zip` bodies, ZIP parts and streamed bodies starting with a ZIP signature are inspected within memory and expansion limits, at most two archive levels. Encrypted, overlapping or unsupported compression is rejected |
| Large text bodies | Scanned in windows. Streamed bodies are held in a temporary file and sent upstream only after the scan finishes |

Rules with a long or unbounded match width need the whole body; if it exceeds
the inspection budget the WAF returns `413`. Plain body windows cover the
worst-case five-fold expansion of three percent-decoding passes.

Routes that parse XML regardless of `Content-Type` belong in `paths.xml_body`.
The WAF then inspects the body as XML and rejects multipart and ZIP content; the
header is forwarded unchanged. Routes that accept only multipart can be listed
in `paths.multipart_body`: if the type is missing or different, the WAF locates
the first boundary line in the body, and rejects the request if there is none.
Do not list routes that accept mixed content.

The decompressor's working memory counts against the inspection memory quota.

## Built-in protections

- **SSRF**: private and cloud metadata targets in the path, query and JSON or
  form bodies, including short, octal and hexadecimal IPv4, mapped IPv6
  loopback, shortened private IPv4, userinfo in URLs and trailing-dot
  `localhost` or metadata names. `file:` URIs are blocked; `gopher`, `dict`,
  FTP, SFTP, TFTP, LDAP, SMB and WebSocket URLs are normalized for private
  target checks.
- **PHP wrappers**: `php://filter`, `php://input`, `phar://`, `zip://` and
  `expect://`.
- **SQL injection** rules cover path, query and body.

## Application rule packs

Rule packs add checks for a specific application framework. A site that sets
`rule_packs` gets exactly those: `[nextjs]`, or `[]` for the general rules only.

A site without `rule_packs` is detected automatically from the responses its
upstream sends to real traffic. No extra request is made and no request waits.

| State | Next.js pack | How it is reached |
|---|---|---|
| Learning | on | Initial state |
| Next.js | on | 3 responses carry a Next.js trace. This state stays until a reset |
| General | off | 500 HTML pages without any trace |

Traces are `x-powered-by: Next.js`, `x-nextjs-*` headers,
`next-router-state-tree` in `Vary`, and `/_next/static` references in `Link` or
in the first 64 KiB of an HTML page (compressed pages are decoded for this).
What clients request is never counted. A clean page is a `200` HTML answer to a
`GET`; one client address contributes at most 25. A single trace on a General
site turns the pack on again.

Progress is saved in `detection.json` in `managed_dir`. It starts over when the
site's upstream address changes, or on a reset from the console or
`POST /internal/config/detection/reset`. `GET /v1/config/detection` shows the
state. Each instance learns on its own.

An application that hides every trace, for example behind a proxy that strips
headers and serves its pages from elsewhere, ends up as General. Set
`rule_packs: [nextjs]` for such a site.

### Updating rules

Rules are also released, signed, from
[webxtra-rules](https://github.com/yestefir/webxtra-rules). Install or update
them into a directory used for nothing else, then point `rules_dir` at it:

```sh
waf --update-rules /var/lib/waf/rules
```

The signature is verified and every rule compiled before anything is written;
an older version, or a failed download, leaves the installed rules in place.
A running engine picks the files up through its rule reload. Keep your own
rules in `rules_overlay_dir`: this directory is overwritten. `--from <dir>`
installs a `bundle.json` and `bundle.json.sig` copied by hand.

The running engine can also check on its own; this is off by default:

```yaml
rules_dir: /var/lib/waf/rules
rule_updates:
  mode: notify # off, notify (log only) or auto (install)
  interval_hours: 24
```

It checks at startup and then every interval. Run `--update-rules` once before
the first start, since the engine will not start with an empty rule directory.
A change to `rule_updates` takes effect after a restart.

### Next.js rule pack

The pack checks internal middleware headers, development endpoints, GET or HEAD
bodies, server action size, and remote image targets. Configure it per site:

```yaml
rule_packs: [nextjs]
nextjs:
  image_hosts: [images.example.com]
  max_action_bytes: 1048576
```

An empty image host list refuses all remote targets. Listed domains must resolve
to public addresses and use the standard HTTP or HTTPS port. The address lookup
has a 500 ms limit. Also restrict egress and validate redirects in Next.js, since
its subsequent lookup may resolve a different address. Existing
`nextjs_image_hosts` and `max_action_bytes` settings remain fallback values for
the pack settings. The `nextjs` rule category controls enforcement.

## Shielded paths

Paths in `paths.shielded` reject cross-site requests, untrusted `Origin` or
`Referer` values and unsafe methods that carry neither. `trusted_domains` accepts
an origin only for the exact listed domain on protected hosts below it; sibling
subdomains are not trusted. With the [browser challenge](challenge.md) enabled,
shielded paths also require a clearance.

## Responses

Text, JSON, XML, JavaScript, CSS and Next.js RSC responses within
`response_inspection_bytes` are scanned before the client receives them.

| Situation | Block mode | Monitor mode |
|---|---|---|
| A response rule matches the body or headers | Generic `500` replaces the upstream response | Event recorded |
| Inspectable response larger than the limit | `502` | |
| Unsupported content encoding on an inspectable type | `502` | Recorded and forwarded |
| `206 Partial Content` with response rules active | `502`, so matches cannot be split across ranges | Recorded, scanned and forwarded |
| More than one `Content-Type` header | `502` | Recorded; body not scanned |
| ZIP response that cannot be opened | Not delivered | |

JSON escapes are resolved before matching, and Base64 content is decoded within
limits. Other non-streaming types get a bounded raw scan; binary content types
are not scanned. gzip, Brotli, zstd and deflate responses are decompressed
first. Response scanning is skipped only for paths in `paths.no_inspect`. Rules
may target `body` and `headers`.

### Streaming responses

SSE and NDJSON streams (and JSON text sequences) are inspected record by record;
`response_inspection_bytes` is the record limit. In block mode a matching or
oversized record ends the stream before it reaches the client. In monitor mode
matches are recorded and forwarded.

A stream can start in block mode only if every active response rule has a known
maximum match width. The default response rules do. **A response rule of your own
with an unbounded repetition (`*`, `+` or `{8,}`) makes block mode answer every
SSE and NDJSON stream with `502`**; write `{0,64}` or `{8}` instead.
`paths.no_inspect` exempts streaming routes you trust. `multipart/mixed` streams
get `502` in block mode and a warning in monitor mode.

## Inspection memory

All request and response inspections share `limits.max_inspection_memory_bytes`
(64 MiB by default).

- A request body scan receives `503` when the quota is exhausted.
- Response memory is reserved after the upstream response headers arrive,
  according to the declared length, or `response_inspection_bytes` when there is
  none. If no memory is free, the WAF waits up to
  `timeouts.request_body_seconds` and then returns `503`; **the upstream may
  already have processed the request**.
- Unused reservations are returned after the body is read. Streamed or
  unknown-length responses hold the full share while they are read.
- Large response reservations leave up to one eighth of the budget free for new
  requests; with the defaults, 15 full shares fit at the same time.

Temporary files for streamed request bodies share
`limits.max_request_spool_bytes` (2 GiB). When it is full new requests get
`503`. Files are removed when the request ends.

## WebSockets

HTTP/1.1 WebSocket tunnels hold a slot of the site concurrency quota while open.
With `ws_upstream`, socket routes and their HTTP polling requests go to that
upstream. `ws_routes` replaces the default `/socket.io` route; matching is done
on path segment boundaries, `strip_prefix` is optional and the query is kept.

Text and binary messages are checked by request and response rules, with limits
on frame and message size. In block mode a match or inspection error closes the
connection; in monitor mode the match is recorded and the message delivered.
