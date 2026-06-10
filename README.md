# Patch Reporter

A small Python tool that collects software security advisories from public vendor pages, cross-references them against your own software inventory (CSV or XLSX), enriches matches with the [CISA Known Exploited Vulnerabilities (KEV) catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog), and produces:

- a CSV and Excel report (`latest_patch_report.csv` / `.xlsx`)
- a single self-contained HTML dashboard (`patch_report_dashboard.html`)
- optionally, a plain-English PDF executive summary generated via the Anthropic Claude API

It's designed for IT / security teams who want a "what should I look at this week?" view without standing up a full vulnerability management stack.

## What it does

For each advisory URL listed in `sources.yaml`:

1. Fetches the page (with a configurable thread pool) and extracts links whose anchor text mentions security/CVE/update/release/vulnerability/patch.
2. Optionally follows the top N candidates per source for deeper text and CVE/version extraction.
3. Scores each item with a small security-term lexicon and pulls out CVE identifiers + plausible version numbers.
4. Cross-references CVEs against the CISA KEV catalog (live CSV).
5. If you provide inventory files, marks each advisory as `in_inventory=Yes/No` and builds a human-readable
   `inventory_cve_affected` field that maps each CVE to the specific app/package and versions you have deployed.
6. Writes CSV, Excel, and an HTML dashboard. Optionally, a plain-language PDF "executive digest" via Claude.

## Quick start

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
copy sources.example.yaml sources.yaml
copy .env.example .env
python patch_reporter.py
```

On macOS / Linux:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
cp sources.example.yaml sources.yaml
cp .env.example .env
python patch_reporter.py
```

Outputs land in the project root:

- `latest_patch_report.csv`
- `latest_patch_report.xlsx`
- `patch_report_dashboard.html` (open in any browser)
- `patch_report_executive_summary.pdf` (only if `ENABLE_CLAUDE_EXECUTIVE_PDF=true` and `ANTHROPIC_API_KEY` is set)

## Inventory format

The repo ships a synthetic `sample_inventory.csv` so the example config works out of the box. Replace it with one or more of your own files.

### CSV (recommended)

Any CSV with at least the `display_name` column (configurable per-file via `app_column`). The optional columns the tool understands are:

| column | purpose |
|---|---|
| `display_name` (or whatever you set as `app_column`) | App name to match against advisories |
| `package_version` | Version installed |
| `package_id` | Alternate identifier; archicture suffixes like `_64` are auto-stripped to build aliases |
| `cves` | Comma-separated CVE IDs already known for that row |
| `severity` | If empty or `no_known_cves`, the row's CVEs/versions are skipped for the vulnerability map |

Other columns are ignored. This makes it easy to point at exports from various endpoint-management / patch-management consoles.

### XLSX

Any Excel workbook where the first two columns of the first sheet are app name and version (order auto-detected). Other columns are ignored. This is handy when you only have a list of installed software with versions.

Multiple inventory files of either type can be listed and they are merged.

## Configuration

Edit `sources.yaml` to set:

- `sources:` — list of vendor security pages to scrape (vendor, app label, URL).
- `inventory_files:` — list of CSV/XLSX inventories to load.
- `inventory_source_mapping.rules:` — keyword rules that route inventory app names to specific vendor advisory URLs. Run `python suggest_inventory_mapping.py` to print a candidate block built from your actual inventory.
- `inventory_source_mapping.default_source_url:` — fallback URL (typically the CISA KEV CSV) for inventory rows that don't match any keyword rule.

Edit `.env` to tune runtime knobs. The full list is documented in `.env.example`, but the most useful ones are:

| env var | default | purpose |
|---|---|---|
| `HTTP_TIMEOUT_SECONDS` | `45` | Per-request HTTP timeout. Some vendor pages are slow. |
| `HTTP_MAX_WORKERS` | `8` | Parallel source fetches. Set to `1` to disable concurrency. |
| `ADVISORY_FETCH_LIMIT_PER_SOURCE` | `25` | How many candidate links per source page to follow for deeper enrichment. |
| `INVENTORY_SOURCE_FILTER_MODE` | `hybrid` | `strict` only fetches sources mapped from your inventory; `hybrid` adds them on top of `sources:`; `off` ignores mapping. |
| `EXCEL_APPEND_MODE` | `false` | If `true`, appends rows to the existing Excel file instead of overwriting. |
| `ENABLE_CLAUDE_EXECUTIVE_PDF` | `false` | If `true` and `ANTHROPIC_API_KEY` is set, generates a plain-language PDF summary at the end of the run. |
| `CLAUDE_MODEL` | `claude-haiku-4-5` | Anthropic model used for the PDF summary. |

## Re-running the report without re-scraping

The CSV is a portable artifact; the dashboard and PDF can be regenerated from it without re-hitting the network:

```powershell
python patch_reporter.py --dashboard
python patch_reporter.py --executive-pdf
```

Both commands accept an optional CSV path as the second argument and otherwise use the env vars `DASHBOARD_CSV` / `EXECUTIVE_PDF_CSV` (default: `latest_patch_report.csv`).

## Output columns

| column | meaning |
|---|---|
| `collected_at_utc` | When the run started |
| `app`, `vendor` | Either the source label or, if a KEV match was found, the KEV `vendorProject + product` |
| `title`, `summary`, `link`, `published_date` | Raw extracted candidate text |
| `security_score` | Heuristic score based on security-term hits + CVE presence |
| `security_terms` | The matched scoring terms |
| `cves` | All CVE IDs found in the candidate text and enriched page |
| `vulnerable_versions` | Versions matched against inventory; falls back to filtered page-extracted versions |
| `inventory_cve_affected` | Human-readable `CVE -> app: versions` map per CVE |
| `in_inventory` | Yes/No flag if the app appears in any provided inventory file |
| `kev_matched`, `kev_*` | Enrichment from the CISA KEV catalog |

## The `suggest_inventory_mapping.py` helper

Maintaining `inventory_source_mapping` by hand gets old. This script reads your inventory files, tokenizes vendor/app names, applies a small list of vendor-specific keyword boosts (Microsoft, Adobe, Apple, Cisco, etc.) and prints a YAML block you can paste directly into `sources.yaml`. It also reports apps that no rule covers and diffs against your current keywords.

```powershell
python suggest_inventory_mapping.py
# or:
python suggest_inventory_mapping.py path\to\sources.yaml
```

## Limitations

- This is HTML scraping, not vendor-supplied structured feeds, so vendor page redesigns will break individual sources. Failures are logged and the run continues.
- "In inventory" matching is name-based; it does not understand vendor product taxonomies. Use the mapping rules + the suggester to get the coverage you want.
- The `vulnerable_versions` and `inventory_cve_affected` fields are heuristics. They are useful for triage, not a substitute for a real vulnerability scanner.
- Public vendor pages have rate limits and TLS quirks; the `HTTP_TIMEOUT_SECONDS` default of 45s is intentionally generous.

## License

No license file is included. If you want to publish this under a specific license, drop a `LICENSE` file in the repo root before pushing.
