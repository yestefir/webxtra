# Attack playbooks

A rule matches one request. A playbook describes an attack the way an attacker
carries it out: as ordered **stages**. Webxtra follows every visitor through
the stages and acts when the attack advances, not only when a single request
looks bad.

Playbooks are written in the `.wxs` language and live in the directory named by
`playbooks_dir` in the configuration. Without that setting the feature is off.

```yaml
playbooks_dir: playbooks   # every *.wxs file in it, sub-folders included
frameworks_dir: rules      # framework folders, see below
```

The directory is reloaded every `rule_reload_interval_seconds`. A script with
an error is reported in the log and the playbooks already loaded stay in use.
A visitor's progress survives a reload for every playbook whose stage names and
`after` links did not change. The scripts are
the framework playbooks in the
[webxtra-rules](https://github.com/yestefir/webxtra-rules) repository
(`rules/<framework>/playbooks/`); the engine ships none.

## Frameworks

`frameworks_dir` points at the `rules/` folder of
[webxtra-rules](https://github.com/yestefir/webxtra-rules). Each framework in
it is a folder:

```
nextjs/
  info/info.yml        how the framework and its version are recognised
  advisories.json      which versions each flaw affects
  playbooks/
    CVE-2025-55182/react2shell.wxs     one folder per CVE (or GHSA id)
    hardening/development_endpoint.wxs checks that belong to no advisory
```

A folder without `info/info.yml` is ignored, so `rules/general/` can sit in the
same directory. The playbooks of a framework are loaded like any other and
carry the framework and the folder name. The engine learns, per site, from the
requests it receives and the responses its upstream sends:

- **Detection.** `detect.signals` in `info.yml` look at the request path
  (`request_path`), request headers (`request_header`), response headers
  (`response_header`) or the start of a response body (`response_body`) with
  `prefix`, `equals`, `exists` or `match` (a regular expression). The framework
  counts as detected when `threshold` signals have fired. A body signal reads
  the first 64 KiB of an uncompressed `text/html` response, or, with
  `path_prefix`, of an HTML or JavaScript response to a request under that
  path. Bodies are read as they pass to the client and only while the signal
  can still teach something: a site whose version is known is not read again.
- **Absence.** After 500 HTML pages without a signal a site counts as not
  running the framework, and its playbooks are left out there. A signal that
  fires later brings them back.
- **Version.** `version.sources` are signals whose `match` has one capture
  group holding the version, for example `Next\.js ([0-9.]+)`; they may read
  a response body too. When the
  version is known, the playbook of a CVE or advisory folder runs only if the
  version is inside a range of that advisory in `advisories.json`. A playbook
  in a folder with no advisory (`hardening/`) always runs.

What is not known is never a reason to leave a playbook out: a site that has
shown nothing yet, an unknown version or an advisory range the engine cannot
read all leave the playbooks on. What a site has learned is kept in memory and
learned again after a restart. A framework folder with a broken `info.yml`
stops the engine from starting; on a reload it is reported and the loaded
playbooks stay.

## Language

```
playbook NAME {
  title "..."            description "..."     cve "CVE-..."
  category rsc_rce       severity critical     # low | medium | high | critical
  mode block             # monitor reports only; block enforces
  key ip                 # ip | ip+ua: who is followed
  window 30m             # how long progress is remembered (10s .. 7d)

  stage NAME {
    after OTHER within 5m         # only after stage OTHER, at most 5m earlier
    when <condition>
    times 4 distinct path in 10m  # repeat count; `distinct FIELD` counts values
    repeat                        # run the actions on every match, not once
    do score +40, tag "x", log "text", deny, block 24h, challenge, reset
  }

  escalate at 80 { log "threshold"  block 24h }   # when the score is reached
}
```

Conditions combine with `and`, `or`, `not` and parentheses.

| Field | Operators |
| --- | --- |
| `method`, `path`, `query`, `host`, `user_agent`, `content_type`, `body` | `==` `!=` `~` `!~` (regex) `contains` `startswith` `endswith` `in [..]` |
| `header("name")` | the same, and `exists` |
| `body_len` | `==` `!=` `<` `<=` `>` `>=` |
| `ip` | `== "addr"`, `in ["10.0.0.0/8"]` (use `not` to negate) |
| `rule("name", ...)` | a built-in rule matched in this request |

Path and query are percent-decoded before they are compared. `r#"..."#` is a
raw string, convenient for regular expressions. Comments start with `#`.
Errors name the line and column.

## What is enforced

- `mode monitor` records every stage and every would-be verdict and never
  denies. Start each new playbook in monitor mode and read the events first.
- `mode block` denies with 403 when a stage runs `deny` or `block`, and refuses
  later requests of a banned visitor until the ban ends.
- A site (or the whole engine) in `mode: monitor` overrides both: its playbooks
  record events as `monitored` and never deny, ban or challenge, whatever their
  own `mode` says.
- Request heads are fed to the stages at screening; request bodies are fed
  window by window while they are inspected. A body stage can follow a head
  stage in the same request.
- State is in memory, per process and bounded; the oldest visitors are dropped
  first. IPv6 visitors are followed per /64.

## Limits to know about

- `challenge` serves the built-in browser challenge to the request that ran it,
  when the challenge is enabled for the site, the WAF is in `block` mode and the
  client is not in `ip_filter.allow`. A visitor who solves it carries the usual
  clearance and passes. It works from stages that match on the request head; a
  stage that matches on the body is too late for it. Later requests are not
  challenged unless a stage runs `challenge` again (use `repeat`).
- `rule("...")` sees the built-in request rules that matched in the single-binary
  proxy. Rule names are checked at load time; an unknown name is an error.
- A token split across two body windows is not seen by a stage regex.
- State is not shared between processes (no Redis yet).
- Only the single-binary proxy runs playbooks; the modular `rule-engine` does not.

## Tooling

```
waf-playbook check playbooks/
waf-playbook try ../webxtra-rules/rules/nextjs/playbooks/react2shell.wxs \
    POST /app -H "next-action: x" -H "content-type: text/x-component" \
    --body '{"_formData":{}}' --then GET /
```

`try` follows one visitor through the listed requests and prints every stage,
score change and verdict. It exits 1 when a request would be denied.

## Example: React2Shell

`react2shell.wxs` (in webxtra-rules, `rules/nextjs/playbooks/`) follows CVE-2025-55182: a probe with a made-up server-function
id, Flight-protocol markers in the body, code-execution primitives and a shell
command, plus a one-request shortcut for forged chunks and a scan for sensitive
files after a probe. It reads the request, not the application version, so it
applies to any framework that ships the affected React Server Components
packages. It describes what to look for and contains no exploit.
