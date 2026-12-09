# NemesIIS (CVE-2026-142748) — proof of concept and target tooling

Pre-authentication code execution in IIS + ASP.NET Framework 4.x through runtime page compilation.
One anonymous GET compiles attacker-chosen VB.NET into a page and runs it in `w3wp.exe` as the
application pool identity.

**For authorized security testing only.** Use it only on systems you have written permission to test.
Running `-c` starts processes on the target. `--check` starts none, but it still compiles and caches a
page on the server (see [Footprint](#footprint)).

Fixed by the December 2026 .NET Framework update (`System.Web` / `System.dll`). The full root-cause
analysis, lab evidence and detection notes are in [`analysis.md`](analysis.md).

## How it works (short)

Three gadgets, chained:

1. **Legacy `...` traversal.** Apps without `httpRuntime targetFramework` ≥ 4.6.2 use legacy path
   handling, where `...` is a parent reference. `IsSuspiciousPhysicalPath` fails open on "too long"
   paths (> 259 chars, or containing a stray `:`), so an alias such as `/a:…/.../.../<file>` maps to any
   file on the application's volume.
2. **Stale query pointer in the cookieless rewrite** (`aspnet_filter.dll` + IIS). With
   `/(X(A))/…/<s × n>/..?<query>`, IIS moves part of the query into the path. ASP.NET then validates
   one path (`Request.Path`) and compiles another (`Request.FilePath`), which defeats the `:` ban and the
   260-char limit.
3. **Unescaped `#ExternalSource` file name.** The physical path is written into generated VB unescaped.
   Curly quotes (`”`) close the string and U+2028 ends the line, so the rest of the alias compiles as
   source. A field initializer in the alias runs when the page object is created, before the
   pipeline's `ScriptModule` exception.

Any `.aspx` without a `Language` attribute compiles as VB. On a stock server the targets are
**compressed component-store copies** of framework pages under `C:\Windows\WinSxS`. Their content
starts with `DCS\x01` or `DCN\x01`, so ASP.NET sees a directive-less, dependency-free page.

## Requirements

- Python 3.8+, standard library only (`universal_poc.py`).
- The `tools/` enumerators need `impacket` and administrative SMB access to the hosts being surveyed.
  They are read-only.

## Quick start

```bash
# Prove code execution without starting a process (prints "Vulnerable" on success)
python3 universal_poc.py http://iis.example.com/ --check

# One command (through cmd.exe), output to stdout
python3 universal_poc.py http://iis.example.com/ -c "whoami"

# Interactive prompt (one GET per command; cd is tracked client-side; .help for local controls)
python3 universal_poc.py http://iis.example.com/

# Known build: try that build's targets first (or only)
python3 universal_poc.py http://iis.example.com/ --check --build 2022
python3 universal_poc.py http://iis.example.com/ --check --build win11 --only-build

# Application other than the site root
python3 universal_poc.py https://iis.example.com/app/ --check -k

# Your own target file (any file on the app's volume that compiles as VB)
python3 universal_poc.py http://iis.example.com/ --check -t "C:\inetpub\wwwroot\legacy\page.aspx"
```

Exit codes: `0` worked, `1` not confirmed / not executed, `2` error, `130` interrupted.

## Request shapes

| `--shape` | Shape | Notes |
|---|---|---|
| `query` (default) | `/(X(A))/<alias>/.../…/<target>/<s × 3k>/..?\..(× k)?x` | The discoverers' shape. Backslash parent references come from the query and reduce `Request.Path` to the application root. Backslashes are not URL segments to IIS, so deep targets fit |
| `path` | `/<alias>/.../…/<target>/<s × n>/(S(x))/..?x/../…/zz&pad=…` | This analysis's original shape. Dot segments reduce `Request.Path` to `/zz`. Costs about twice the URL segments (32-segment IIS limit) |

Both shapes are field-tested on Server 2016. The path shape is also tested on Server 2022 (lab) and
Windows 11.

## Targets by Windows build

`--list-targets` prints the built-in list with the evidence for each entry. Order within a build follows
the evidence. Without `--build`, one plain GET reads the `Server` header: IIS 8.5 means 2012 R2, and
IIS 10.0 is tried as 2022, 2016, Windows 11 25H2, 24H2 and then Windows 10.

| Build | `--build` | Stock targets | Evidence |
|---|---|---|---|
| Server 2012 R2 (9600) | `2012r2` | RD Web Access `Default.aspx`, Essentials pages, PSWA `logon.aspx`; Web Admin per .NET update | Present on every scanned host; not executed (no IIS host available) |
| Server 2016 (14393) | `2016` | RD Web Access, `WebFeed.aspx`, Essentials, PSWA; Web Admin per .NET update | **Executed** (4 targets, both shapes) |
| Server 2019 (17763) | `2019` | RD Web Access (computed name) | Not observed |
| Server 2022 (20348) | `2022` | .NET 4.8 Web Admin `error.aspx`/`default.aspx` (amd64 + x86), `WebFeed.aspx` | **Executed** (lab); present on every scanned host |
| Windows 10 (19041–19045) | `win10` | .NET 4.8 Web Admin 4.0.15805.0 | Present on some hosts (2 of 5) |
| Windows 11 24H2 (26100) | `24h2` | .NET 3.5 Web Admin 10.0.26100.1; .NET 4.8.1 Web Admin 4.0.15920.100 | Present on some hosts (~20%) |
| Windows 11 25H2 (26200) | `win11`, `25h2` | .NET 4.8.1 Web Admin 4.0.15920.100 (the write-up's target) | Present on most hosts (~70%) |
| Server 2025 (26100) | `2025` | RD Web Access (computed name) | Not observed |

On Windows 10/11 the same store directory is compressed on some hosts and plain on others. Where it is
plain there is no stock target, and you need an application target (next section).

### Application targets and precompilation markers

`tools/site_enum.py` reads `applicationHost.config` and each application's `web.config` over SMB. It
reports:
- legacy path handling (`targetFramework`)
- `defaultLanguage`
- precompilation state
- usable pages: `Language="VB"`, no language (default VB), and **precompilation marker files**

Marker files are the text placeholders `aspnet_compiler` leaves for every page of a precompiled site. When
the precompiled tree is not itself the IIS application root, the requesting application compiles a marker
as a directive-less VB page. This is how Windows 11 was executed in the field.

```bash
KRB5CCNAME=user.ccache python3 tools/site_enum.py -k -d corp.example --dc-ip DC web01.corp.example \
    -o sites.json --targets-dir targets/
python3 universal_poc.py http://web01.corp.example/ --check --targets-file targets/web01.targets
```

### Building a targets database for an environment

```bash
export KRB5CCNAME=user.ccache
# hosts.txt: "<fqdn> <build>" per line (build from AD operatingSystemVersion)
python3 tools/sxs_quick.py  -k -d corp.example --dc-ip DC hosts.txt -o quick.json   # seconds per host
python3 tools/build_targets_db.py quick.json -o targets_db.json
python3 universal_poc.py http://iis.example.com/ --check --build 2016 --targets-db targets_db.json
```

| Tool | Purpose |
|---|---|
| `tools/sxs_quick.py` | Lists only the component families that hold targets (server-side wildcard) and classifies their pages. Fast, for many hosts |
| `tools/sxs_enum.py` | Full walk of `WinSxS` on one host, for discovering new families on a new build. Also `--from-json` to reclassify |
| `tools/sxs_verify.py` | Checks a candidate list per build on many hosts |
| `tools/build_targets_db.py` | Merges results into `targets_db.json`: usable copies vs `DCH` stubs counted separately, sorted by coverage |
| `tools/site_enum.py` | Application pages and precompilation markers for hosts without store targets |

Page classes: `compressed` (`DCS`/`DCN`, no parser hazards), `plain-vb` (plain text with no directive),
`stub` (12-byte `DCH` servicing placeholder, not used), and `*-hazard` (compressed bytes that happen to
contain `<%`, `runat` or `#include`, so excluded).

`targets_db.json` in this repository holds per-build coverage from one environment (component paths
and counts only).

## Limits

- The app must use legacy path handling: no `httpRuntime targetFramework` ≥ 4.6.2 (or the
  `UseLegacyPathHandling` switch turned on).
- The target must be on the application's volume, and the application directory plus the target path
  must fit 32 URL segments. With the default shape that means up to about 11 levels with 12 `...`
  segments (`--up` raises it).
- The alias assumes the target's first pragma site is inside a `Sub`. That holds for stock targets,
  directive-less pages and markers. Pages with server controls or `<script runat>` blocks may need a
  different opening.
- Commands are ASCII and non-interactive, carried in the `X-C` request header.
- Error details are hidden from remote clients. The tool keys on the `@NEM@` sentinel in a `200`.
- Front ends can stop it early: one field host returned a bare `400` for any `:` or `/.../` in the path
  (cause not identified).

## Footprint

- **IIS log:** `cs-uri-stem` holds the alias (smart quotes, U+2028, VB keywords) and `WinSxS`, or the
  target path, with a literal `?` in the stem.
- **Host:** one `App_Web_*` assembly per distinct alias + target under `Temporary ASP.NET Files`. The
  compiled page answers the same URL again until patched or cleaned.
- **Processes:** for `-c` and the interactive mode, `w3wp.exe` → `cmd.exe` → the command.

Detection ideas and Microsoft/WAF vendor signatures are listed in [`analysis.md`](analysis.md),
"Detection and mitigation candidates".

## Repository layout

```
universal_poc.py          the PoC (stdlib only)
targets_db.json           per-build stock target coverage (optional input, --targets-db)
analysis.md               root cause, lab and field evidence, detection
tools/                    read-only SMB enumerators (impacket)
```

`.gitignore` excludes credentials (`*.ccache`) and engagement data (`scope.txt`, `sysinfo.txt`, `org/`,
`enum/`, `logs/`).

## References

- Searchlight Cyber (Adam Kues), *NemesIIS: The Path to RCE in Microsoft IIS*, 2026-12-09 —
  <https://slcyber.io/research/nemesiis-writeup>
- Microsoft, CVE-2026-142748, December 2026 .NET Framework update
