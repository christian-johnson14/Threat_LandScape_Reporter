import csv
import datetime as dt
import io
import json
import os
import re
import sys
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import asdict, dataclass
from functools import lru_cache
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

import requests
import yaml
from bs4 import BeautifulSoup
from dateutil import parser as date_parser
from openpyxl import Workbook, load_workbook


SECURITY_KEYWORDS: Dict[str, int] = {
    "critical": 5,
    "cve": 5,
    "vulnerability": 4,
    "exploit": 5,
    "remote code execution": 5,
    "rce": 5,
    "privilege escalation": 4,
    "sandbox escape": 4,
    "buffer overflow": 4,
    "patch": 2,
    "security": 3,
    "mitigation": 2,
}
REQUEST_HEADERS: Dict[str, str] = {
    "User-Agent": "PatchReporter/1.0 (+security-update-collector)",
    "Accept": "text/html,application/xhtml+xml,application/xml,text/csv,*/*",
}

# Compile hot-path regex patterns once.
_NON_ALNUM_RE = re.compile(r"[^a-z0-9]+")
_CVE_DASH_NORM_RE = re.compile(r"[\u2010-\u2015\u2212]")
_CVE_SPACED_RE = re.compile(r"\bCVE[\s_]+(\d{4})[\s_]+(\d{4,7})\b", re.IGNORECASE)
_CVE_PATTERN = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
_VERSION_PATTERN = re.compile(
    r"\b(?:v(?:ersion)?\s*)?(\d{1,4}(?:\.\d{1,4}){1,5}(?:[-_a-zA-Z0-9]+)?)\b",
    re.IGNORECASE,
)
_LOOSE_VERSION_RE = re.compile(r"\d+\.\d+")
_HAS_SVG_PATH_CHARS_RE = re.compile(r"\d[a-z]{1,4}\d", re.IGNORECASE)
_ISO_TIME_FRAGMENT_RE = re.compile(r"\d{2}\.\d{6,}z\b")
_ANCHOR_KEYWORDS: Tuple[str, ...] = ("security", "cve", "update", "release", "vulnerability", "patch")

# Output column order used by CSV and Excel exporters.
OUTPUT_HEADERS: Tuple[str, ...] = (
    "collected_at_utc",
    "app",
    "vendor",
    "title",
    "published_date",
    "security_score",
    "security_terms",
    "in_inventory",
    "cves",
    "vulnerable_versions",
    "inventory_cve_affected",
    "kev_matched",
    "kev_vendor_projects",
    "kev_products",
    "kev_due_date",
    "kev_ransomware_use",
    "kev_notes",
    "link",
    "summary",
)

# Shared HTTP session reused across all fetches for connection pooling and keep-alive.
_HTTP_SESSION = requests.Session()
_HTTP_SESSION.headers.update(REQUEST_HEADERS)

# Guards thread-shared structures during parallel source collection.
_PRINT_LOCK = threading.Lock()
_CACHE_LOCK = threading.Lock()


def _log(message: str) -> None:
    """Thread-safe stdout logger to avoid interleaved messages under concurrency."""
    with _PRINT_LOCK:
        print(message)


@dataclass
class Source:
    app: str
    vendor: str
    url: str
    type: str = "html"


@dataclass
class InventoryFile:
    name: str
    path: str
    type: str = "csv"
    app_column: str = "display_name"


@dataclass
class InventorySourceMappingRule:
    vendor: str
    source_url: str
    match_keywords: List[str]


@dataclass
class InventorySourceMapping:
    rules: List[InventorySourceMappingRule]
    default_source_url: str = ""


@dataclass
class PatchRecord:
    collected_at_utc: str
    app: str
    vendor: str
    title: str
    published_date: str
    security_score: int
    security_terms: str
    in_inventory: str
    cves: str
    vulnerable_versions: str
    inventory_cve_affected: str
    kev_matched: str
    kev_vendor_projects: str
    kev_products: str
    kev_due_date: str
    kev_ransomware_use: str
    kev_notes: str
    link: str
    summary: str


def load_env_file(path: str = ".env") -> Dict[str, str]:
    values: Dict[str, str] = {}
    if not os.path.exists(path):
        return values
    with open(path, "r", encoding="utf-8") as env_file:
        for raw_line in env_file:
            line = raw_line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, value = line.split("=", 1)
            values[key.strip()] = value.strip()
    return values


def env(name: str, fallback: str = "") -> str:
    return os.getenv(name, fallback)


def load_sources_config(path: str) -> Tuple[List[Source], List[InventoryFile], InventorySourceMapping]:
    with open(path, "r", encoding="utf-8") as file:
        data = yaml.safe_load(file) or {}
    raw_sources = data.get("sources", [])
    raw_inventory = data.get("inventory_files", [])
    raw_mapping = data.get("inventory_source_mapping", {}) or {}
    raw_rules = raw_mapping.get("rules", []) or []
    mapping = InventorySourceMapping(
        rules=[
            InventorySourceMappingRule(
                vendor=str(item.get("vendor", "")).strip(),
                source_url=str(item.get("source_url", "")).strip(),
                match_keywords=[str(k).strip().lower() for k in item.get("match_keywords", []) if str(k).strip()],
            )
            for item in raw_rules
        ],
        default_source_url=str(raw_mapping.get("default_source_url", "")).strip(),
    )
    return (
        [Source(**item) for item in raw_sources],
        [InventoryFile(**item) for item in raw_inventory],
        mapping,
    )


@lru_cache(maxsize=8192)
def normalize_match_value(value: str) -> str:
    if not value:
        return ""
    return _NON_ALNUM_RE.sub(" ", value.lower()).strip()


def looks_like_version(value: str) -> bool:
    text = (value or "").strip()
    if not text:
        return False
    return bool(_LOOSE_VERSION_RE.search(text))


def looks_like_plausible_patch_version(value: str) -> bool:
    """
    True if a token looks like a software release (semver-ish), not CSS/SVG/path noise.
    Used to filter extract_versions() output before it lands in vulnerable_versions.
    """
    v = (value or "").strip()
    if not v or len(v) > 40:
        return False
    vl = v.lower().rstrip(".")
    if any(x in vl for x in ("rem", "rgba", "hsla", "deg", "vh", "vw", "dpi", "dpcm")):
        return False
    if vl.endswith(("rem", "em", "ex", "ch", "pt", "cm", "mm", "in", "pc")):
        return False
    if vl.endswith("z") and re.match(r"^\d+\.\d", vl):
        return False
    if _HAS_SVG_PATH_CHARS_RE.search(vl):
        return False
    if _ISO_TIME_FRAGMENT_RE.search(vl):
        return False

    core = v[1:] if (v.lower().startswith("v") and len(v) > 1 and v[1].isdigit()) else v
    parts = core.split(".")
    if len(parts) < 2:
        return False

    def bad_leading_zero(seg: str) -> bool:
        return len(seg) > 1 and seg[0] == "0" and seg.isdigit()

    def numeric_seg_ok(seg: str) -> bool:
        return seg.isdigit() and not bad_leading_zero(seg) and int(seg) <= 999999

    last = parts[-1]
    tail_after_dot = ""
    msep = re.search(r"[-+]", last)
    if msep:
        last_head = last[: msep.start()]
        tail_after_dot = last[msep.start() :]
        parts = parts[:-1] + [last_head]

    for seg in parts:
        if not seg:
            return False
        if not numeric_seg_ok(seg):
            return False

    if tail_after_dot:
        if not re.match(r"^[-+][-a-z0-9._+]{0,24}$", tail_after_dot, re.IGNORECASE):
            return False
        if _HAS_SVG_PATH_CHARS_RE.search(tail_after_dot):
            return False
    return True


def parse_inventory_xlsx_first_two_columns(inventory_path: str) -> List[Dict[str, str]]:
    rows: List[Dict[str, str]] = []
    workbook = load_workbook(inventory_path, read_only=True, data_only=True)
    sheet = workbook[workbook.sheetnames[0]]
    first = True
    for row in sheet.iter_rows(values_only=True):
        if not row:
            continue
        col1 = str(row[0] if len(row) > 0 and row[0] is not None else "").strip()
        col2 = str(row[1] if len(row) > 1 and row[1] is not None else "").strip()
        if first:
            first = False
            h1 = col1.lower()
            h2 = col2.lower()
            if ("version" in h1 or "name" in h1) or ("version" in h2 or "name" in h2):
                continue
        if not col1 and not col2:
            continue

        if looks_like_version(col1) and not looks_like_version(col2):
            package_version = col1
            app_name = col2
        elif looks_like_version(col2) and not looks_like_version(col1):
            package_version = col2
            app_name = col1
        else:
            app_name = col1
            package_version = col2

        rows.append(
            {
                "app_name": app_name.strip(),
                "package_version": package_version.strip(),
                "package_id": "",
                "cves": "",
                "severity": "",
            }
        )
    return rows


def parse_inventory_rows(item: InventoryFile, inventory_path: str) -> List[Dict[str, str]]:
    if item.type == "csv":
        parsed_rows: List[Dict[str, str]] = []
        with open(inventory_path, "r", encoding="utf-8-sig", newline="") as file:
            reader = csv.DictReader(file)
            for row in reader:
                parsed_rows.append(
                    {
                        "app_name": (row.get(item.app_column) or "").strip(),
                        "package_version": (row.get("package_version") or "").strip(),
                        "package_id": (row.get("package_id") or "").strip(),
                        "cves": str(row.get("cves", "")).strip(),
                        "severity": str(row.get("severity", "")).strip(),
                    }
                )
        return parsed_rows
    if item.type == "xlsx":
        return parse_inventory_xlsx_first_two_columns(inventory_path)
    raise ValueError(f"Unsupported inventory file type '{item.type}' for {item.name}.")


def _resolve_inventory_path(config_path: str, inventory_path: str) -> str:
    if os.path.isabs(inventory_path):
        return inventory_path
    base_dir = os.path.dirname(os.path.abspath(config_path))
    return os.path.join(base_dir, inventory_path)


def parse_all_inventory_files(
    config_path: str,
    inventory_files: Sequence[InventoryFile],
) -> List[Tuple[InventoryFile, List[Dict[str, str]]]]:
    """Read each inventory file exactly once and cache the parsed rows."""
    parsed: List[Tuple[InventoryFile, List[Dict[str, str]]]] = []
    for item in inventory_files:
        inventory_path = _resolve_inventory_path(config_path, item.path)
        if not os.path.exists(inventory_path):
            print(f"[WARN] Inventory file not found: {inventory_path}")
            continue
        try:
            parsed.append((item, parse_inventory_rows(item, inventory_path)))
        except Exception as exc:
            print(f"[WARN] Failed to read inventory file '{inventory_path}': {exc}")
    return parsed


def build_inventory_mapped_source_urls(
    config_path: str,
    inventory_files: Sequence[InventoryFile],
    mapping: InventorySourceMapping,
    prepared: Optional[Sequence[Tuple[InventoryFile, List[Dict[str, str]]]]] = None,
) -> Set[str]:
    mapped_urls: Set[str] = set()
    parsed = prepared if prepared is not None else parse_all_inventory_files(config_path, inventory_files)
    rules = mapping.rules
    default_url = mapping.default_source_url
    for _item, rows in parsed:
        for row in rows:
            app_name = (row.get("app_name") or "").strip().lower()
            if not app_name:
                continue
            matched = False
            for rule in rules:
                if rule.source_url and any(k in app_name for k in rule.match_keywords):
                    mapped_urls.add(rule.source_url)
                    matched = True
                    break
            if not matched and default_url:
                mapped_urls.add(default_url)
    return mapped_urls


def load_inventory_apps(
    config_path: str,
    inventory_files: Sequence[InventoryFile],
    prepared: Optional[Sequence[Tuple[InventoryFile, List[Dict[str, str]]]]] = None,
) -> Set[str]:
    app_names: Set[str] = set()
    parsed = prepared if prepared is not None else parse_all_inventory_files(config_path, inventory_files)
    for _item, rows in parsed:
        for row in rows:
            raw_value = (row.get("app_name") or "").strip()
            if raw_value:
                app_names.add(normalize_match_value(raw_value))
    return app_names


def has_non_empty_cves(value: str) -> bool:
    raw = (value or "").strip()
    if not raw or raw == "{}" or raw == "[]" or raw.lower() == "no_known_cves":
        return False
    return len(extract_cves(raw)) > 0


def parse_cves_field(value: str) -> List[str]:
    return extract_cves(value or "")


_ARCH_RE = re.compile(r"\b(x64|x86|64|32|arm64)\b")
_WHITESPACE_RE = re.compile(r"\s+")


def normalize_cve_text(text: str) -> str:
    if not text:
        return ""
    normalized = _CVE_DASH_NORM_RE.sub("-", text)
    normalized = _CVE_SPACED_RE.sub(r"CVE-\1-\2", normalized)
    return normalized


def build_package_aliases(package_id: str) -> Set[str]:
    aliases: Set[str] = set()
    normalized = normalize_match_value(package_id)
    if normalized:
        aliases.add(normalized)
        cleaned = _WHITESPACE_RE.sub(" ", _ARCH_RE.sub(" ", normalized)).strip()
        if cleaned:
            aliases.add(cleaned)
    return aliases


def load_inventory_vulnerable_versions(
    config_path: str,
    inventory_files: Sequence[InventoryFile],
    prepared: Optional[Sequence[Tuple[InventoryFile, List[Dict[str, str]]]]] = None,
) -> Tuple[
    Dict[str, Set[str]],
    Dict[str, Set[str]],
    Dict[str, Set[str]],
    Dict[Tuple[str, str], Set[str]],
    Dict[str, Set[str]],
    Dict[str, Set[str]],
    Dict[str, str],
]:
    versions_by_app: Dict[str, Set[str]] = {}
    versions_by_alias: Dict[str, Set[str]] = {}
    versions_by_cve: Dict[str, Set[str]] = {}
    versions_by_cve_and_target: Dict[Tuple[str, str], Set[str]] = {}
    cves_by_app: Dict[str, Set[str]] = {}
    cves_by_alias: Dict[str, Set[str]] = {}
    target_display: Dict[str, str] = {}
    parsed = prepared if prepared is not None else parse_all_inventory_files(config_path, inventory_files)

    for item, rows in parsed:
        is_csv = item.type == "csv"
        for row in rows:
            app_name = (row.get("app_name") or "").strip()
            pkg_version = (row.get("package_version") or "").strip()
            if not app_name or not pkg_version:
                continue
            package_id = (row.get("package_id") or "").strip()
            if is_csv:
                cves_value = str(row.get("cves", "")).strip()
                severity_value = str(row.get("severity", "")).strip()
                if not has_non_empty_cves(cves_value) and severity_value.lower() in {"", "no_known_cves"}:
                    continue
            else:
                # XLSX inventory-only files: keep version data even without CVE columns.
                cves_value = ""
            key = normalize_match_value(app_name)
            if not key:
                continue
            target_display.setdefault(key, app_name[:200])
            versions_by_app.setdefault(key, set()).add(pkg_version)
            cve_list = parse_cves_field(cves_value) if cves_value else []
            if cve_list:
                cves_by_app.setdefault(key, set()).update(cve_list)
                for cve in cve_list:
                    versions_by_cve.setdefault(cve, set()).add(pkg_version)
                    versions_by_cve_and_target.setdefault((cve, key), set()).add(pkg_version)
            for alias in build_package_aliases(package_id):
                if not alias:
                    continue
                target_display.setdefault(alias, (package_id or alias).strip()[:200] or alias[:200])
                versions_by_alias.setdefault(alias, set()).add(pkg_version)
                if cve_list:
                    cves_by_alias.setdefault(alias, set()).update(cve_list)
                    for cve in cve_list:
                        versions_by_cve_and_target.setdefault((cve, alias), set()).add(pkg_version)
    return (
        versions_by_app,
        versions_by_alias,
        versions_by_cve,
        versions_by_cve_and_target,
        cves_by_app,
        cves_by_alias,
        target_display,
    )


def lookup_inventory_cves(
    targets: Sequence[str],
    cves_by_app: Dict[str, Set[str]],
    cves_by_alias: Dict[str, Set[str]],
) -> List[str]:
    found: Set[str] = set()
    normalized_targets = [normalize_match_value(t) for t in targets if normalize_match_value(t)]
    for target in normalized_targets:
        found.update(cves_by_app.get(target, set()))
        found.update(cves_by_alias.get(target, set()))
    if found:
        return sorted(found)
    for target in normalized_targets:
        for app_key, cves in cves_by_app.items():
            if target in app_key or app_key in target:
                found.update(cves)
        for alias_key, cves in cves_by_alias.items():
            if target in alias_key or alias_key in target:
                found.update(cves)
    return sorted(found)


def lookup_inventory_versions(
    targets: Sequence[str],
    cves: Sequence[str],
    vulnerable_versions_by_app: Dict[str, Set[str]],
    vulnerable_versions_by_alias: Dict[str, Set[str]],
    versions_by_cve: Dict[str, Set[str]],
    versions_by_cve_and_target: Dict[Tuple[str, str], Set[str]],
) -> List[str]:
    found: Set[str] = set()
    normalized_targets = [normalize_match_value(t) for t in targets if normalize_match_value(t)]
    normalized_cves = [c.upper() for c in cves]
    if not normalized_targets and not normalized_cves:
        return []

    # Most deterministic path: CVE + app/alias target.
    for cve in normalized_cves:
        for target in normalized_targets:
            found.update(versions_by_cve_and_target.get((cve, target), set()))

    if found:
        return sorted(found)

    # Fallback: any version observed for these CVEs.
    for cve in normalized_cves:
        found.update(versions_by_cve.get(cve, set()))

    for target in normalized_targets:
        if target in vulnerable_versions_by_app:
            found.update(vulnerable_versions_by_app[target])
        if target in vulnerable_versions_by_alias:
            found.update(vulnerable_versions_by_alias[target])

    if found:
        return sorted(found)

    # Fuzzy fallback: accept containment for close naming variants.
    for target in normalized_targets:
        for app_key, versions in vulnerable_versions_by_app.items():
            if target in app_key or app_key in target:
                found.update(versions)
        for alias_key, versions in vulnerable_versions_by_alias.items():
            if target in alias_key or alias_key in target:
                found.update(versions)
    return sorted(found)


def build_inventory_cve_affected_summary(
    targets: Sequence[str],
    cves: Sequence[str],
    target_display: Dict[str, str],
    versions_by_cve_and_target: Dict[Tuple[str, str], Set[str]],
    vulnerable_versions_by_app: Dict[str, Set[str]],
    vulnerable_versions_by_alias: Dict[str, Set[str]],
    versions_by_cve: Dict[str, Set[str]],
    max_versions_per_label: int = 14,
    max_total_length: int = 2000,
) -> str:
    """Human-readable CVE -> inventory app/package -> versions (per CVE, not a flat list)."""
    normalized_targets = [normalize_match_value(t) for t in targets if normalize_match_value(t)]
    if not cves:
        return ""

    def collect_for_cve(cve: str) -> Dict[str, Set[str]]:
        """Map display label -> versions for one CVE."""
        label_versions: Dict[str, Set[str]] = {}

        def add(label: str, vers: Set[str]) -> None:
            if not label or not vers:
                return
            label_versions.setdefault(label, set()).update(vers)

        for target in normalized_targets:
            vs = versions_by_cve_and_target.get((cve, target), set())
            if vs:
                lbl = target_display.get(target, target)
                add(lbl, vs)

        for target in normalized_targets:
            for app_key, _ in vulnerable_versions_by_app.items():
                if app_key == target:
                    continue
                if not (target in app_key or app_key in target):
                    continue
                vs = versions_by_cve_and_target.get((cve, app_key), set())
                if vs:
                    add(target_display.get(app_key, app_key), vs)

        for target in normalized_targets:
            for alias_key, _ in vulnerable_versions_by_alias.items():
                if alias_key == target:
                    continue
                if not (target in alias_key or alias_key in target):
                    continue
                vs = versions_by_cve_and_target.get((cve, alias_key), set())
                if vs:
                    add(target_display.get(alias_key, alias_key), vs)

        if not label_versions:
            unscoped = versions_by_cve.get(cve, set())
            if unscoped:
                add("Unscoped (CVE in inventory; no app/package row matched this advisory)", unscoped)
        return label_versions

    blocks: List[str] = []
    for cve in sorted({c.upper() for c in cves}):
        label_versions = collect_for_cve(cve)
        if not label_versions:
            continue
        product_parts: List[str] = []
        for label in sorted(label_versions.keys()):
            vers = sorted(label_versions[label])
            if len(vers) > max_versions_per_label:
                shown = ", ".join(vers[:max_versions_per_label])
                product_parts.append(f"{label}: {shown}, ... (+{len(vers) - max_versions_per_label} more)")
            else:
                product_parts.append(f"{label}: {', '.join(vers)}")
        blocks.append(f"{cve} -> " + "; ".join(product_parts))

    text = " | ".join(blocks)
    if len(text) > max_total_length:
        return text[: max_total_length - 1] + "..."
    return text


def fetch_html(url: str, timeout_seconds: int = 20) -> str:
    response = _HTTP_SESSION.get(url, timeout=timeout_seconds)
    response.raise_for_status()
    return response.text


def fetch_json(url: str, timeout_seconds: int = 20) -> Dict:
    response = _HTTP_SESSION.get(url, timeout=timeout_seconds)
    response.raise_for_status()
    return response.json()


def fetch_text(url: str, timeout_seconds: int = 20) -> str:
    response = _HTTP_SESSION.get(url, timeout=timeout_seconds)
    response.raise_for_status()
    return response.text


def load_cisa_kev_index(url: str) -> Dict[str, Dict[str, str]]:
    csv_text = fetch_text(url)
    vulnerabilities = list(csv.DictReader(io.StringIO(csv_text)))
    index: Dict[str, Dict[str, str]] = {}
    for item in vulnerabilities:
        cve_id = str(item.get("cveID", "")).strip().upper()
        if not cve_id:
            continue
        index[cve_id] = {
            "vendorProject": str(item.get("vendorProject", "")),
            "product": str(item.get("product", "")),
            "vulnerabilityName": str(item.get("vulnerabilityName", "")),
            "dateAdded": str(item.get("dateAdded", "")),
            "dueDate": str(item.get("dueDate", "")),
            "knownRansomwareCampaignUse": str(item.get("knownRansomwareCampaignUse", "")),
            "notes": str(item.get("notes", "")),
        }
    return index


def extract_candidates_from_html(html: str, base_url: str) -> List[Dict[str, str]]:
    soup = BeautifulSoup(html, "html.parser")
    candidates: List[Dict[str, str]] = []
    for link in soup.find_all("a", href=True):
        text = " ".join(link.get_text(" ", strip=True).split())
        href = link["href"].strip()
        if not text or len(text) < 10:
            continue

        abs_link = requests.compat.urljoin(base_url, href)
        near_text = text.lower()
        if any(k in near_text for k in _ANCHOR_KEYWORDS):
            candidates.append(
                {
                    "title": text[:220],
                    "summary": text[:450],
                    "link": abs_link,
                    "published_date": "",
                }
            )
    return dedupe_candidates(candidates)


def extract_text_content_from_html(html: str, max_chars: int = 12000) -> str:
    soup = BeautifulSoup(html, "html.parser")
    for tag in soup(["script", "style", "noscript"]):
        tag.extract()
    text = " ".join(soup.get_text(" ", strip=True).split())
    return text[:max_chars]


def enrich_candidate_with_page_details(
    candidate: Dict[str, str],
    content_cache: Dict[str, Dict[str, str]],
    timeout_seconds: int = 20,
) -> Dict[str, str]:
    link = (candidate.get("link") or "").strip()
    if not link:
        return candidate

    with _CACHE_LOCK:
        page_payload = content_cache.get(link)

    if page_payload is None:
        try:
            page_html = fetch_html(link, timeout_seconds=timeout_seconds)
            page_text = extract_text_content_from_html(page_html)
            page_cves = extract_cves(page_html)
            page_versions = extract_versions(page_html)
        except Exception:
            page_text = ""
            page_cves = []
            page_versions = []
        page_payload = {
            "page_text": page_text,
            "cves_hint": ", ".join(page_cves[:80]),
            "versions_hint": ", ".join(page_versions[:80]),
        }
        with _CACHE_LOCK:
            # Re-check under lock so a concurrent thread's fetch wins if it raced ahead.
            page_payload = content_cache.setdefault(link, page_payload)

    page_text = str(page_payload.get("page_text", ""))
    if page_text:
        base_summary = candidate.get("summary", "")
        merged_summary = f"{base_summary} {page_text}".strip()
        candidate["summary"] = merged_summary[:3000]
        if not candidate.get("title"):
            candidate["title"] = page_text[:220]
    existing_cve_hint = candidate.get("cves_hint", "")
    merged_cve_hint = f"{existing_cve_hint} {page_payload.get('cves_hint', '')} {candidate.get('link', '')}".strip()
    candidate["cves_hint"] = ", ".join(extract_cves(merged_cve_hint))

    existing_version_hint = candidate.get("versions_hint", "")
    merged_version_hint = f"{existing_version_hint} {page_payload.get('versions_hint', '')}".strip()
    candidate["versions_hint"] = ", ".join(extract_versions(merged_version_hint))
    return candidate


def dedupe_candidates(candidates: Sequence[Dict[str, str]]) -> List[Dict[str, str]]:
    seen = set()
    deduped = []
    for item in candidates:
        key = (item.get("title", "").strip().lower(), item.get("link", "").strip().lower())
        if key in seen:
            continue
        seen.add(key)
        deduped.append(item)
    return deduped


def score_security(text: str) -> Dict[str, object]:
    if not text:
        return {"score": 0, "hits": []}
    lower = text.lower()
    score = 0
    hits: List[str] = []
    for term, points in SECURITY_KEYWORDS.items():
        if term in lower:
            score += points
            hits.append(term)
    cves = _CVE_PATTERN.findall(text)
    if cves:
        score += 3
        hits.extend(sorted({c.upper() for c in cves}))
    return {"score": score, "hits": sorted(set(hits))}


def extract_cves(text: str) -> List[str]:
    if not text:
        return []
    normalized = normalize_cve_text(text)
    return sorted({c.upper() for c in _CVE_PATTERN.findall(normalized)})


def extract_versions(text: str) -> List[str]:
    if not text:
        return []
    matches = _VERSION_PATTERN.findall(text)
    cleaned: Set[str] = set()
    for m in matches:
        value = m.strip().strip(".")
        if value and "." in value and any(ch.isdigit() for ch in value):
            cleaned.add(value)
    return sorted(cleaned)


def normalize_date(raw_date: str) -> str:
    if not raw_date:
        return ""
    try:
        return date_parser.parse(raw_date).date().isoformat()
    except Exception:
        return raw_date[:30]


def build_kev_fields(cves: Sequence[str], kev_index: Dict[str, Dict[str, str]]) -> Dict[str, str]:
    matches = [cve for cve in cves if cve in kev_index]
    if not matches:
        return {
            "kev_matched": "No",
            "kev_vendor_projects": "",
            "kev_products": "",
            "kev_app_items": "",
            "kev_due_date": "",
            "kev_ransomware_use": "",
            "kev_notes": "",
        }

    due_dates: Set[str] = set()
    ransomware_flags: Set[str] = set()
    vendor_projects: Set[str] = set()
    products: Set[str] = set()
    app_items: Set[str] = set()
    note_parts: List[str] = []
    for cve in matches:
        entry = kev_index[cve]
        if entry.get("dueDate"):
            due_dates.add(entry["dueDate"])
        if entry.get("knownRansomwareCampaignUse"):
            ransomware_flags.add(entry["knownRansomwareCampaignUse"])
        vuln_name = entry.get("vulnerabilityName", "")
        vendor = entry.get("vendorProject", "")
        product = entry.get("product", "")
        if vendor:
            vendor_projects.add(vendor)
        if product:
            products.add(product)
        app_item = " ".join(part for part in [vendor, product] if part).strip()
        if app_item:
            app_items.add(app_item)
        note_parts.append(f"{cve}: {vendor} {product} - {vuln_name}".strip())

    return {
        "kev_matched": "Yes",
        "kev_vendor_projects": ", ".join(sorted(vendor_projects)),
        "kev_products": ", ".join(sorted(products)),
        "kev_app_items": ", ".join(sorted(app_items)),
        "kev_due_date": ", ".join(sorted(due_dates)),
        "kev_ransomware_use": ", ".join(sorted(ransomware_flags)),
        "kev_notes": " | ".join(note_parts)[:500],
    }


def to_patch_record(
    source: Source,
    candidate: Dict[str, str],
    kev_index: Dict[str, Dict[str, str]],
    inventory_apps: Set[str],
    vulnerable_versions_by_app: Dict[str, Set[str]],
    vulnerable_versions_by_alias: Dict[str, Set[str]],
    versions_by_cve: Dict[str, Set[str]],
    versions_by_cve_and_target: Dict[Tuple[str, str], Set[str]],
    cves_by_app: Dict[str, Set[str]],
    cves_by_alias: Dict[str, Set[str]],
    inventory_target_display: Dict[str, str],
    collected_at_utc: str = "",
) -> PatchRecord:
    combined_text = f"{candidate.get('title', '')} {candidate.get('summary', '')}"
    sec = score_security(combined_text)
    cves = sorted(set(extract_cves(combined_text) + extract_cves(candidate.get("cves_hint", ""))))
    kev_fields = build_kev_fields(cves, kev_index)
    app_value = kev_fields["kev_app_items"] if kev_fields["kev_app_items"] else source.app
    version_lookup_targets = [app_value, source.app, candidate.get("title", ""), kev_fields["kev_products"]]
    match_targets = [
        app_value,
        source.app,
        candidate.get("title", ""),
        kev_fields["kev_vendor_projects"],
        kev_fields["kev_products"],
    ]
    in_inventory = "No"
    for target in match_targets:
        normalized_target = normalize_match_value(target)
        if normalized_target and normalized_target in inventory_apps:
            in_inventory = "Yes"
            break
    if not cves:
        cves = lookup_inventory_cves(
            [app_value, source.app, candidate.get("title", ""), kev_fields["kev_products"]],
            cves_by_app,
            cves_by_alias,
        )
    if cves:
        raw_page_versions = sorted(
            set(extract_versions(combined_text) + extract_versions(candidate.get("versions_hint", "")))
        )
        page_versions = sorted({v for v in raw_page_versions if looks_like_plausible_patch_version(v)})
        inv_versions = lookup_inventory_versions(
            version_lookup_targets,
            cves,
            vulnerable_versions_by_app,
            vulnerable_versions_by_alias,
            versions_by_cve,
            versions_by_cve_and_target,
        )
        versions = inv_versions if inv_versions else page_versions
    else:
        versions = []

    inventory_cve_affected = build_inventory_cve_affected_summary(
        version_lookup_targets,
        cves,
        inventory_target_display,
        versions_by_cve_and_target,
        vulnerable_versions_by_app,
        vulnerable_versions_by_alias,
        versions_by_cve,
    )
    return PatchRecord(
        collected_at_utc=collected_at_utc
        or dt.datetime.now(dt.UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z"),
        app=app_value[:220],
        vendor=source.vendor,
        title=candidate.get("title", "")[:220],
        published_date=normalize_date(candidate.get("published_date", "")),
        security_score=int(sec["score"]),
        security_terms=", ".join(sec["hits"])[:300],
        in_inventory=in_inventory,
        cves=", ".join(cves),
        vulnerable_versions=", ".join(versions)[:300],
        inventory_cve_affected=inventory_cve_affected,
        kev_matched=kev_fields["kev_matched"],
        kev_vendor_projects=kev_fields["kev_vendor_projects"][:300],
        kev_products=kev_fields["kev_products"][:300],
        kev_due_date=kev_fields["kev_due_date"],
        kev_ransomware_use=kev_fields["kev_ransomware_use"],
        kev_notes=kev_fields["kev_notes"],
        link=candidate.get("link", ""),
        summary=candidate.get("summary", "")[:500],
    )


def collect_records(
    sources: Sequence[Source],
    kev_index: Dict[str, Dict[str, str]],
    inventory_apps: Set[str],
    vulnerable_versions_by_app: Dict[str, Set[str]],
    vulnerable_versions_by_alias: Dict[str, Set[str]],
    versions_by_cve: Dict[str, Set[str]],
    versions_by_cve_and_target: Dict[Tuple[str, str], Set[str]],
    cves_by_app: Dict[str, Set[str]],
    cves_by_alias: Dict[str, Set[str]],
    inventory_target_display: Dict[str, str],
    allowed_source_urls: Set[str],
    source_filter_mode: str,
    advisory_fetch_limit_per_source: int,
    min_security_score: int = 1,
    http_timeout_seconds: int = 45,
    max_workers: int = 8,
) -> List[PatchRecord]:
    collected_at_utc = dt.datetime.now(dt.UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    content_cache: Dict[str, Dict[str, str]] = {}

    eligible_sources: List[Source] = []
    for source in sources:
        if source_filter_mode == "strict" and allowed_source_urls and source.url not in allowed_source_urls:
            continue
        if source.type != "html":
            _log(f"[WARN] Unsupported source type '{source.type}' for {source.app}.")
            continue
        eligible_sources.append(source)

    if not eligible_sources:
        return []

    enrich_cutoff = max(0, advisory_fetch_limit_per_source)

    def process_source(source: Source) -> List[PatchRecord]:
        try:
            html = fetch_html(source.url, timeout_seconds=http_timeout_seconds)
        except Exception as exc:
            _log(f"[ERROR] Failed to fetch {source.app}: {exc}")
            return []
        try:
            candidates = extract_candidates_from_html(html, source.url)
        except Exception as exc:
            _log(f"[ERROR] Failed to parse {source.app}: {exc}")
            return []

        local_records: List[PatchRecord] = []
        for index, candidate in enumerate(candidates):
            if index < enrich_cutoff:
                candidate = enrich_candidate_with_page_details(
                    candidate, content_cache, timeout_seconds=http_timeout_seconds
                )
            record = to_patch_record(
                source,
                candidate,
                kev_index,
                inventory_apps,
                vulnerable_versions_by_app,
                vulnerable_versions_by_alias,
                versions_by_cve,
                versions_by_cve_and_target,
                cves_by_app,
                cves_by_alias,
                inventory_target_display,
                collected_at_utc=collected_at_utc,
            )
            if record.security_score >= min_security_score:
                local_records.append(record)
        _log(f"[INFO] {source.app}: {len(candidates)} candidates found.")
        return local_records

    workers = max(1, min(max_workers, len(eligible_sources)))
    records: List[PatchRecord] = []
    if workers == 1:
        for source in eligible_sources:
            records.extend(process_source(source))
        return records

    with ThreadPoolExecutor(max_workers=workers, thread_name_prefix="patch-src") as pool:
        futures = {pool.submit(process_source, source): source for source in eligible_sources}
        for future in as_completed(futures):
            source = futures[future]
            try:
                records.extend(future.result())
            except Exception as exc:
                _log(f"[ERROR] Failed to process {source.app}: {exc}")
    return records


def as_row(record: PatchRecord) -> List[str]:
    return [
        record.collected_at_utc,
        record.app,
        record.vendor,
        record.title,
        record.published_date,
        str(record.security_score),
        record.security_terms,
        record.in_inventory,
        record.cves,
        record.vulnerable_versions,
        record.inventory_cve_affected,
        record.kev_matched,
        record.kev_vendor_projects,
        record.kev_products,
        record.kev_due_date,
        record.kev_ransomware_use,
        record.kev_notes,
        record.link,
        record.summary,
    ]


def export_csv(records: Sequence[PatchRecord], path: str = "latest_patch_report.csv") -> None:
    with open(path, "w", encoding="utf-8", newline="") as file:
        writer = csv.writer(file)
        writer.writerow(OUTPUT_HEADERS)
        writer.writerows(as_row(record) for record in records)
    print(f"[INFO] CSV exported: {path} ({len(records)} rows)")


def export_excel(
    records: Sequence[PatchRecord],
    path: str = "latest_patch_report.xlsx",
    worksheet_name: str = "Security Updates",
    append: bool = False,
) -> None:
    """Write the records to an Excel workbook.

    By default this overwrites ``path`` so re-runs do not accumulate duplicate rows.
    Set ``append=True`` (or env ``EXCEL_APPEND_MODE=true``) to append to an existing file.
    """
    headers = list(OUTPUT_HEADERS)
    rows = [as_row(r) for r in records]

    if append and os.path.exists(path):
        workbook = load_workbook(path)
        worksheet = (
            workbook[worksheet_name]
            if worksheet_name in workbook.sheetnames
            else workbook.create_sheet(worksheet_name)
        )
        if worksheet.max_row == 1 and worksheet.cell(row=1, column=1).value is None:
            worksheet.append(headers)
        for row in rows:
            worksheet.append(row)
        verb = "appended"
    else:
        workbook = Workbook()
        worksheet = workbook.active
        worksheet.title = worksheet_name
        worksheet.append(headers)
        for row in rows:
            worksheet.append(row)
        verb = "written"

    workbook.save(path)
    print(f"[INFO] Excel export complete: {len(rows)} rows {verb} to {path}.")


def load_patch_records_from_csv(path: str) -> List[PatchRecord]:
    if not os.path.exists(path):
        raise FileNotFoundError(f"CSV not found: {path}")
    records: List[PatchRecord] = []
    with open(path, "r", encoding="utf-8-sig", newline="") as handle:
        reader = csv.DictReader(handle)
        if not reader.fieldnames:
            raise ValueError("CSV has no header row.")
        required = {"collected_at_utc", "app", "vendor", "title"}
        if not required.issubset({h.strip() for h in reader.fieldnames}):
            raise ValueError("CSV is missing columns from a patch_reporter export.")

        def col(row: Dict[str, str], name: str, default: str = "") -> str:
            return (row.get(name) or default).strip()

        for row in reader:

            def c(name: str, default: str = "") -> str:
                return col(row, name, default)

            try:
                score = int(c("security_score") or "0")
            except ValueError:
                score = 0
            records.append(
                PatchRecord(
                    collected_at_utc=c("collected_at_utc"),
                    app=c("app"),
                    vendor=c("vendor"),
                    title=c("title"),
                    published_date=c("published_date"),
                    security_score=score,
                    security_terms=c("security_terms"),
                    in_inventory=c("in_inventory", "No"),
                    cves=c("cves"),
                    vulnerable_versions=c("vulnerable_versions"),
                    inventory_cve_affected=c("inventory_cve_affected"),
                    kev_matched=c("kev_matched", "No"),
                    kev_vendor_projects=c("kev_vendor_projects"),
                    kev_products=c("kev_products"),
                    kev_due_date=c("kev_due_date"),
                    kev_ransomware_use=c("kev_ransomware_use"),
                    kev_notes=c("kev_notes"),
                    link=c("link"),
                    summary=c("summary"),
                )
            )
    return records


def build_executive_data_bundle(records: Sequence[PatchRecord], max_rows: int) -> str:
    subset = list(records)[: max(0, max_rows)]
    lines: List[str] = [
        f"Rows included below: {len(subset)} (limited to the top {max_rows} rows already sorted by priority score).",
        "",
    ]
    for i, r in enumerate(subset, 1):
        lines.append(f"--- Item {i} ---")
        lines.append(f"Vendor: {r.vendor}")
        lines.append(f"Source feed: {r.app}")
        lines.append(f"Headline: {r.title}")
        if r.published_date:
            lines.append(f"Published date (if known): {r.published_date}")
        lines.append(
            f"Automated priority score: {r.security_score} "
            "(higher means more security-related wording was detected in the advisory text)"
        )
        lines.append(f"In your device/software inventory: {r.in_inventory}")
        if r.cves:
            lines.append(f"CVE identifiers mentioned: {r.cves[:1200]}")
        if r.inventory_cve_affected:
            lines.append(f"Inventory mapping (plain): {r.inventory_cve_affected[:1500]}")
        elif r.vulnerable_versions:
            lines.append(f"Version hints (may be incomplete): {r.vulnerable_versions[:500]}")
        if r.kev_matched == "Yes":
            lines.append("Listed on CISA Known Exploited Vulnerabilities (KEV) catalog: Yes")
            if r.kev_products:
                lines.append(f"KEV product context: {r.kev_products[:400]}")
            if r.kev_notes:
                lines.append(f"KEV notes: {r.kev_notes[:500]}")
            if r.kev_due_date:
                lines.append(f"KEV due date (if any): {r.kev_due_date}")
        lines.append(f"Advisory link: {r.link}")
        if r.summary:
            lines.append(f"Short excerpt: {r.summary[:600]}")
        lines.append("")
    return "\n".join(lines)


def _call_claude_messages_api(api_key: str, model: str, system_prompt: str, user_prompt: str) -> str:
    payload = {
        "model": model,
        "max_tokens": 6000,
        "system": system_prompt,
        "messages": [{"role": "user", "content": user_prompt}],
    }
    response = requests.post(
        "https://api.anthropic.com/v1/messages",
        headers={
            "x-api-key": api_key,
            "anthropic-version": "2023-06-01",
            "content-type": "application/json",
        },
        json=payload,
        timeout=180,
    )
    if response.status_code != 200:
        raise RuntimeError(f"Claude API error {response.status_code}: {response.text[:1200]}")
    data = response.json()
    parts: List[str] = []
    for block in data.get("content", []):
        if isinstance(block, dict) and block.get("type") == "text":
            parts.append(str(block.get("text", "")))
    text = "".join(parts).strip()
    if not text:
        raise RuntimeError("Claude returned an empty response.")
    return text


def export_narrative_pdf(
    narrative_plain_text: str,
    output_path: str,
    cover_title: str,
    subtitle: str,
) -> None:
    from xml.sax.saxutils import escape

    from reportlab.lib.pagesizes import letter
    from reportlab.lib.styles import getSampleStyleSheet
    from reportlab.lib.units import inch
    from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer

    styles = getSampleStyleSheet()
    doc = SimpleDocTemplate(
        output_path,
        pagesize=letter,
        leftMargin=inch * 0.75,
        rightMargin=inch * 0.75,
        topMargin=inch * 0.75,
        bottomMargin=inch * 0.75,
    )
    story: List[object] = []
    story.append(Paragraph(escape(cover_title), styles["Title"]))
    story.append(Spacer(1, 0.1 * inch))
    story.append(Paragraph(escape(subtitle), styles["Italic"]))
    story.append(Spacer(1, 0.35 * inch))
    body = styles["BodyText"]
    body.fontSize = 11
    body.leading = 14

    for block in re.split(r"\n{2,}", narrative_plain_text.strip()):
        block = block.strip()
        if not block:
            continue
        for line in block.splitlines():
            line = line.strip()
            if not line:
                story.append(Spacer(1, 0.06 * inch))
                continue
            story.append(Paragraph(escape(line), body))
            story.append(Spacer(1, 0.04 * inch))
        story.append(Spacer(1, 0.1 * inch))

    doc.build(story)


def maybe_generate_executive_pdf(records: Sequence[PatchRecord], force: bool = False) -> None:
    enabled = force or env("ENABLE_CLAUDE_EXECUTIVE_PDF", "").strip().lower() in {"1", "true", "yes", "on"}
    if not enabled:
        return
    api_key = env("ANTHROPIC_API_KEY", "").strip()
    if not api_key:
        msg = "ANTHROPIC_API_KEY is not set; cannot generate executive PDF."
        if force:
            print(f"[ERROR] {msg}")
            sys.exit(1)
        print(f"[WARN] ENABLE_CLAUDE_EXECUTIVE_PDF is set but {msg}")
        return
    model = env("CLAUDE_MODEL", "claude-haiku-4-5").strip()
    out_path = env("EXECUTIVE_PDF_OUTPUT", "patch_report_executive_summary.pdf").strip() or (
        "patch_report_executive_summary.pdf"
    )
    max_rows = max(5, int(env("EXECUTIVE_PDF_MAX_ROWS", "40")))
    if not records:
        print("[WARN] No records to summarize; skipping executive PDF.")
        return

    print(f"[INFO] Generating executive PDF via Claude ({model}) ...")
    data_bundle = build_executive_data_bundle(records, max_rows)
    generated_at = dt.datetime.now(dt.UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")

    system_prompt = (
        "You are preparing a short, professional security awareness digest for executives and non-technical readers. "
        "Use plain English, short sentences, and clear section headings on their own lines. "
        "Avoid acronyms unless you explain them once (for example spell out 'Common Vulnerabilities and Exposures (CVE)' "
        "on first use). Do not invent facts: only describe what appears in the data. If something is unknown, say so. "
        "Emphasize items that appear in the organization's inventory and any CISA KEV / due-date urgency when present. "
        "Output plain text only (no Markdown symbols like #, *, or **). Use blank lines between sections."
    )
    user_prompt = (
        f"Report generated at UTC: {generated_at}\n\n"
        "Below is structured software-security advisory data collected by an internal tool. "
        "Write a digest of roughly 450 to 900 words with these sections in order:\n"
        "Section title line: What this summary covers\n"
        "One short paragraph.\n\n"
        "Section title line: Big picture themes\n"
        "A short bullet list using a leading dash and space at the start of each line.\n\n"
        "Section title line: What may matter for our organization\n"
        "Focus on inventory matches; if the data does not mention inventory, say that clearly.\n\n"
        "Section title line: Urgent attention items\n"
        "Highlight anything tied to CISA KEV or explicit due dates in plain language.\n\n"
        "Section title line: Suggested next steps for leaders\n"
        "Patch coordination, internal communications, or asking IT for a technical briefing.\n\n"
        "End with one short paragraph reminding readers this is advisory information and IT should confirm severity "
        "and patching plans.\n\n"
        "RAW DATA FROM TOOL\n"
        "==================\n"
        f"{data_bundle}"
    )
    if len(user_prompt) > 190_000:
        user_prompt = user_prompt[:190_000] + "\n\n[TRUNCATED FOR SIZE]"

    narrative = _call_claude_messages_api(
        api_key=api_key,
        model=model,
        system_prompt=system_prompt,
        user_prompt=user_prompt,
    )
    export_narrative_pdf(
        narrative,
        out_path,
        cover_title="Security Update Digest",
        subtitle=f"Plain-language summary - Generated {generated_at} UTC",
    )
    print(f"[INFO] Executive PDF written: {out_path}")


def record_environment_overlap(r: PatchRecord) -> bool:
    """True when this row ties public advisories to inventory in a security-relevant way."""
    if (r.in_inventory or "").strip() != "Yes":
        return False
    has_cve = bool((r.cves or "").strip())
    has_inv_map = bool((r.inventory_cve_affected or "").strip())
    kev = (r.kev_matched or "").strip().lower() == "yes"
    return has_cve or has_inv_map or kev


def summarize_environment_vulnerabilities(
    records: Sequence[PatchRecord],
    inventory_configured: bool,
) -> Dict[str, Any]:
    inv_yes = sum(1 for r in records if (r.in_inventory or "").strip() == "Yes")
    overlap = sum(1 for r in records if record_environment_overlap(r))
    kev_inv = sum(
        1
        for r in records
        if (r.in_inventory or "").strip() == "Yes" and (r.kev_matched or "").strip().lower() == "yes"
    )
    has_active = overlap > 0
    if not inventory_configured:
        status = "unknown"
        headline = "Inventory not configured"
        detail = (
            "Add inventory files under inventory_files in sources.yaml and re-run. "
            "Without inventory, this dashboard cannot tell if advisories affect your environment."
        )
    elif has_active:
        status = "yes"
        headline = "Yes - potential exposure in your environment"
        detail = (
            f"{overlap} advisory row(s) match software in your inventory and include a CVE, "
            "inventory version mapping, and/or a CISA KEV hit. This is based on automated matching, not a live "
            "vulnerability scan; IT should confirm patch status."
        )
    else:
        status = "no"
        headline = "No - no inventory-matched CVE signals in this export"
        detail = (
            "None of the collected rows both matched your inventory and carried CVE / inventory-CVE mapping / "
            "KEV signals in this run. You may still have unpatched systems; this only reflects this report's data."
        )
    return {
        "status": status,
        "headline": headline,
        "detail": detail,
        "activeOverlapCount": overlap,
        "inventoryMatchCount": inv_yes,
        "kevWithInventoryCount": kev_inv,
        "totalRows": len(records),
        "inventoryConfigured": inventory_configured,
    }


def export_dashboard_html(
    records: Sequence[PatchRecord],
    path: str,
    inventory_configured: bool,
) -> None:
    summary = summarize_environment_vulnerabilities(records, inventory_configured)
    generated = dt.datetime.now(dt.UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    rows_out: List[Dict[str, Any]] = []
    for r in records:
        d = asdict(r)
        d["environmentOverlap"] = record_environment_overlap(r)
        rows_out.append(d)

    payload = {
        "generatedAtUtc": generated,
        "environment": summary,
        "records": rows_out,
    }
    json_text = json.dumps(payload, ensure_ascii=False)
    json_text = json_text.replace("</", "<\\/")

    template = r"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Patch report dashboard</title>
  <style>
    :root {
      --bg: #0f1419;
      --card: #1a2332;
      --text: #e8eef7;
      --muted: #9db0c9;
      --border: #2d3d52;
      --yes: #c84c4c;
      --no: #3d9a6a;
      --unknown: #c9a227;
      --accent: #5b9fd4;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0; font-family: "Segoe UI", system-ui, sans-serif; background: var(--bg); color: var(--text);
      line-height: 1.45;
    }
    .wrap { max-width: 1280px; margin: 0 auto; padding: 1.25rem 1.5rem 3rem; }
    h1 { font-size: 1.35rem; font-weight: 600; margin: 0 0 0.25rem; }
    .sub { color: var(--muted); font-size: 0.9rem; margin-bottom: 1.25rem; }
    .status-banner {
      border-radius: 12px; padding: 1.25rem 1.5rem; margin-bottom: 1.25rem; border: 1px solid var(--border);
    }
    .status-banner.yes { background: rgba(200, 76, 76, 0.12); border-color: rgba(200, 76, 76, 0.45); }
    .status-banner.no { background: rgba(61, 154, 106, 0.12); border-color: rgba(61, 154, 106, 0.45); }
    .status-banner.unknown { background: rgba(201, 162, 39, 0.12); border-color: rgba(201, 162, 39, 0.45); }
    .status-label { font-size: 0.75rem; text-transform: uppercase; letter-spacing: 0.06em; color: var(--muted); margin-bottom: 0.35rem; }
    .status-headline { font-size: 1.25rem; font-weight: 700; margin-bottom: 0.5rem; }
    .status-detail { color: var(--muted); font-size: 0.95rem; max-width: 72ch; }
    .grid {
      display: grid; grid-template-columns: repeat(auto-fill, minmax(160px, 1fr)); gap: 0.75rem; margin-bottom: 1.25rem;
    }
    .card {
      background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 0.85rem 1rem;
    }
    .card .v { font-size: 1.35rem; font-weight: 700; color: var(--accent); }
    .card .k { font-size: 0.72rem; color: var(--muted); text-transform: uppercase; letter-spacing: 0.04em; }
    .toolbar { display: flex; flex-wrap: wrap; gap: 0.75rem; align-items: center; margin-bottom: 0.75rem; }
    input[type="search"] {
      flex: 1; min-width: 200px; padding: 0.55rem 0.75rem; border-radius: 8px; border: 1px solid var(--border);
      background: var(--card); color: var(--text); font-size: 0.95rem;
    }
    .table-wrap { overflow-x: auto; border: 1px solid var(--border); border-radius: 10px; }
    table { width: 100%; border-collapse: collapse; font-size: 0.82rem; }
    th, td { padding: 0.5rem 0.65rem; text-align: left; border-bottom: 1px solid var(--border); vertical-align: top; }
    th { background: var(--card); color: var(--muted); font-weight: 600; position: sticky; top: 0; }
    tr:hover td { background: rgba(91, 159, 212, 0.06); }
    .badge {
      display: inline-block; padding: 0.15rem 0.45rem; border-radius: 6px; font-size: 0.72rem; font-weight: 600;
    }
    .badge.yes { background: rgba(200, 76, 76, 0.25); color: #f5a8a8; }
    .badge.no { background: rgba(157, 176, 201, 0.2); color: var(--muted); }
    .badge.env { background: rgba(200, 76, 76, 0.35); color: #fff; }
    .badge.env-clear { background: rgba(61, 154, 106, 0.3); color: #b8f0d4; }
    a { color: var(--accent); }
    .truncate { max-width: 280px; display: inline-block; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; vertical-align: bottom; }
  </style>
</head>
<body>
  <div class="wrap">
    <h1>Patch intelligence dashboard</h1>
    <p class="sub">Generated <span id="gen"></span> - Advisory data merged with optional inventory</p>

    <div id="banner" class="status-banner"></div>

    <div class="grid" id="stats"></div>

    <div class="toolbar">
      <input type="search" id="q" placeholder="Filter by vendor, title, CVE, app..." />
    </div>
    <div class="table-wrap">
      <table>
        <thead>
          <tr>
            <th>Environment</th>
            <th>Score</th>
            <th>Inventory</th>
            <th>KEV</th>
            <th>Vendor</th>
            <th>Feed</th>
            <th>Title</th>
            <th>CVEs</th>
            <th>Link</th>
          </tr>
        </thead>
        <tbody id="tbody"></tbody>
      </table>
    </div>
  </div>

  <script type="application/json" id="boot">__DATA_JSON__</script>
  <script>
(function() {
  const boot = JSON.parse(document.getElementById("boot").textContent);
  const env = boot.environment;
  document.getElementById("gen").textContent = boot.generatedAtUtc;

  const banner = document.getElementById("banner");
  banner.classList.add(env.status);
  const lab = document.createElement("div");
  lab.className = "status-label";
  lab.textContent = "Active vulnerabilities in our environment (this report)";
  const head = document.createElement("div");
  head.className = "status-headline";
  head.textContent = env.headline;
  const det = document.createElement("div");
  det.className = "status-detail";
  det.textContent = env.detail;
  banner.appendChild(lab);
  banner.appendChild(head);
  banner.appendChild(det);

  const stats = document.getElementById("stats");
  const cards = [
    ["Total rows", boot.records.length],
    ["Inventory overlap rows", env.inventoryMatchCount],
    ["Inventory + CVE / KEV signal", env.activeOverlapCount],
    ["KEV + in inventory", env.kevWithInventoryCount]
  ];
  cards.forEach(function(c) {
    const el = document.createElement("div");
    el.className = "card";
    el.innerHTML = "<div class=\"k\"></div><div class=\"v\"></div>";
    el.querySelector(".k").textContent = c[0];
    el.querySelector(".v").textContent = String(c[1]);
    stats.appendChild(el);
  });

  const tbody = document.getElementById("tbody");
  boot.records.forEach(function(r) {
    const tr = document.createElement("tr");
    const hay = [r.vendor, r.app, r.title, r.cves || "", r.inventory_cve_affected || ""].join(" ").toLowerCase();
    tr.dataset.haystack = hay;

    function td(html) {
      const cell = document.createElement("td");
      cell.innerHTML = html;
      tr.appendChild(cell);
    }

    const envCell = r.environmentOverlap
      ? "<span class=\"badge env\">Review</span>"
      : "<span class=\"badge env-clear\">-</span>";
    const inv = (r.in_inventory || "").toLowerCase() === "yes"
      ? "<span class=\"badge yes\">Yes</span>"
      : "<span class=\"badge no\">No</span>";
    const kev = (r.kev_matched || "").toLowerCase() === "yes"
      ? "<span class=\"badge yes\">Yes</span>"
      : "<span class=\"badge no\">No</span>";
    const cves = (r.cves || "");
    const cvesShort = cves.length > 120 ? cves.slice(0, 120) + "..." : cves;

    td(envCell);
    td(String(r.security_score));
    td(inv);
    td(kev);
    const tdV = document.createElement("td");
    tdV.textContent = r.vendor || "";
    tr.appendChild(tdV);
    const tdA = document.createElement("td");
    tdA.textContent = r.app || "";
    tr.appendChild(tdA);
    const tdT = document.createElement("td");
    const sp = document.createElement("span");
    sp.className = "truncate";
    sp.title = r.title || "";
    sp.textContent = r.title || "";
    tdT.appendChild(sp);
    tr.appendChild(tdT);
    const tdC = document.createElement("td");
    const sc = document.createElement("span");
    sc.className = "truncate";
    sc.title = cves;
    sc.textContent = cvesShort;
    tdC.appendChild(sc);
    tr.appendChild(tdC);
    const tdL = document.createElement("td");
    if (r.link) {
      const a = document.createElement("a");
      a.href = r.link;
      a.target = "_blank";
      a.rel = "noopener";
      a.textContent = "Open";
      tdL.appendChild(a);
    }
    tr.appendChild(tdL);

    tbody.appendChild(tr);
  });

  document.getElementById("q").addEventListener("input", function(ev) {
    const q = ev.target.value.trim().toLowerCase();
    tbody.querySelectorAll("tr").forEach(function(tr) {
      const h = tr.dataset.haystack || "";
      tr.style.display = !q || h.indexOf(q) !== -1 ? "" : "none";
    });
  });
})();
  </script>
</body>
</html>"""

    html = template.replace("__DATA_JSON__", json_text)
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(html)


def main() -> None:
    env_values = load_env_file(".env")
    for key, value in env_values.items():
        os.environ.setdefault(key, value)

    sources_file = env("SOURCES_FILE", "sources.yaml")
    excel_output_file = env("EXCEL_OUTPUT_FILE", "latest_patch_report.xlsx")
    excel_sheet_name = env("EXCEL_SHEET_NAME", "Security Updates")
    cisa_kev_enabled = env("CISA_KEV_ENABLED", "true").strip().lower() in {"1", "true", "yes", "on"}
    cisa_kev_url = env(
        "CISA_KEV_URL",
        "https://www.cisa.gov/sites/default/files/csv/known_exploited_vulnerabilities.csv",
    )
    advisory_fetch_limit_per_source = int(env("ADVISORY_FETCH_LIMIT_PER_SOURCE", "25"))
    http_timeout_seconds = max(5, int(env("HTTP_TIMEOUT_SECONDS", "45")))
    http_max_workers = max(1, int(env("HTTP_MAX_WORKERS", "8")))
    excel_append_mode = env("EXCEL_APPEND_MODE", "").strip().lower() in {"1", "true", "yes", "on"}
    print(f"[INFO] HTTP timeout: {http_timeout_seconds}s - workers: {http_max_workers}")
    source_filter_mode = env("INVENTORY_SOURCE_FILTER_MODE", "hybrid").strip().lower()
    if source_filter_mode not in {"strict", "hybrid", "off"}:
        source_filter_mode = "hybrid"

    if not os.path.exists(sources_file):
        raise FileNotFoundError(
            f"{sources_file} not found. Copy sources.example.yaml to sources.yaml and edit your source list."
        )

    kev_index: Dict[str, Dict[str, str]] = {}
    if cisa_kev_enabled:
        try:
            kev_index = load_cisa_kev_index(cisa_kev_url)
            print(f"[INFO] Loaded CISA KEV catalog: {len(kev_index)} CVEs.")
        except Exception as exc:
            print(f"[WARN] Failed to load CISA KEV feed: {exc}. Continuing without KEV enrichment.")

    sources, inventory_files, inventory_source_mapping = load_sources_config(sources_file)
    # Parse each inventory file exactly once and reuse the rows across all three loaders.
    prepared_inventory = parse_all_inventory_files(sources_file, inventory_files)
    mapped_source_urls = build_inventory_mapped_source_urls(
        sources_file, inventory_files, inventory_source_mapping, prepared=prepared_inventory
    )
    inventory_apps = load_inventory_apps(sources_file, inventory_files, prepared=prepared_inventory)
    (
        vulnerable_versions_by_app,
        vulnerable_versions_by_alias,
        versions_by_cve,
        versions_by_cve_and_target,
        cves_by_app,
        cves_by_alias,
        inventory_target_display,
    ) = load_inventory_vulnerable_versions(sources_file, inventory_files, prepared=prepared_inventory)
    if inventory_apps:
        print(f"[INFO] Loaded inventory app names: {len(inventory_apps)}")
    if vulnerable_versions_by_app:
        print(f"[INFO] Loaded vulnerable app versions: {len(vulnerable_versions_by_app)} apps.")
    if mapped_source_urls:
        print(f"[INFO] Inventory mapped source URLs: {len(mapped_source_urls)}")
    print(f"[INFO] Inventory source filter mode: {source_filter_mode}")
    records = collect_records(
        sources,
        kev_index=kev_index,
        inventory_apps=inventory_apps,
        vulnerable_versions_by_app=vulnerable_versions_by_app,
        vulnerable_versions_by_alias=vulnerable_versions_by_alias,
        versions_by_cve=versions_by_cve,
        versions_by_cve_and_target=versions_by_cve_and_target,
        cves_by_app=cves_by_app,
        cves_by_alias=cves_by_alias,
        inventory_target_display=inventory_target_display,
        allowed_source_urls=mapped_source_urls,
        source_filter_mode=source_filter_mode,
        advisory_fetch_limit_per_source=advisory_fetch_limit_per_source,
        min_security_score=1,
        http_timeout_seconds=http_timeout_seconds,
        max_workers=http_max_workers,
    )
    records.sort(key=lambda r: (r.security_score, r.app), reverse=True)

    export_csv(records)
    export_excel(records, excel_output_file, excel_sheet_name, append=excel_append_mode)
    try:
        maybe_generate_executive_pdf(records)
    except Exception as exc:
        print(f"[WARN] Executive PDF generation failed: {exc}")

    dashboard_path = env("DASHBOARD_OUTPUT", "patch_report_dashboard.html").strip() or "patch_report_dashboard.html"
    try:
        export_dashboard_html(records, dashboard_path, len(inventory_files) > 0)
        print(f"[INFO] Dashboard written: {dashboard_path}")
    except Exception as exc:
        print(f"[WARN] Dashboard export failed: {exc}")


if __name__ == "__main__":
    if len(sys.argv) >= 2 and sys.argv[1] == "--executive-pdf":
        env_values = load_env_file(".env")
        for key, value in env_values.items():
            os.environ.setdefault(key, value)
        csv_arg = sys.argv[2] if len(sys.argv) > 2 else env("EXECUTIVE_PDF_CSV", "latest_patch_report.csv")
        pdf_records = load_patch_records_from_csv(csv_arg)
        pdf_records.sort(key=lambda r: (r.security_score, r.app), reverse=True)
        try:
            maybe_generate_executive_pdf(pdf_records, force=True)
        except Exception as exc:
            print(f"[ERROR] {exc}")
            sys.exit(1)
    elif len(sys.argv) >= 2 and sys.argv[1] == "--dashboard":
        env_values = load_env_file(".env")
        for key, value in env_values.items():
            os.environ.setdefault(key, value)
        csv_arg = sys.argv[2] if len(sys.argv) > 2 else env("DASHBOARD_CSV", "latest_patch_report.csv")
        dash_path = env("DASHBOARD_OUTPUT", "patch_report_dashboard.html").strip() or "patch_report_dashboard.html"
        dash_records = load_patch_records_from_csv(csv_arg)
        dash_records.sort(key=lambda r: (r.security_score, r.app), reverse=True)
        try:
            export_dashboard_html(dash_records, dash_path, True)
            print(f"[INFO] Dashboard written: {dash_path}")
        except Exception as exc:
            print(f"[ERROR] {exc}")
            sys.exit(1)
    else:
        main()
