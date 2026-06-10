#!/usr/bin/env python3
"""
Suggest inventory_source_mapping rules by scanning inventory app names vs sources.yaml advisory URLs.

Usage:
  python suggest_inventory_mapping.py [path/to/sources.yaml]

Uses the same inventory_files paths and parsing logic as patch_reporter (relative paths resolved
against the YAML file directory).

Output: printed YAML snippet for copy/paste plus coverage notes and overlap with existing rules.
"""

import os
import re
import sys
from typing import Dict, Iterable, List, Sequence, Tuple

from patch_reporter import InventoryFile, load_sources_config, parse_inventory_rows


TOKEN_SPLIT = re.compile(r"[^a-z0-9]+", re.I)
SHORT_OK = frozenset(
    {"hp", "msi", "rds", "wsl", "ide", "sql", "365", ".net"}
)
SKIP_TOKENS = frozenset(
    {
        "inc",
        "llc",
        "ltd",
        "corp",
        "corporation",
        "technologies",
        "software",
        "application",
        "applications",
        "update",
        "updates",
        "security",
        "advisory",
        "advisories",
        "releases",
        "release",
        "notices",
        "bulletins",
        "installer",
        "bit",
        "for",
        "the",
        "and",
        "x64",
        "x86",
        "based",
        "systems",
        "client",
        "preview",
        "cumulative",
    }
)


def load_env_defaults() -> None:
    patch_dir = os.path.dirname(os.path.abspath(__file__))
    env_path = os.path.join(patch_dir, ".env")
    if os.path.isfile(env_path):
        with open(env_path, "r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                k, v = line.split("=", 1)
                os.environ.setdefault(k.strip(), v.strip())


def collect_inventory_apps(config_path: str, inventory_files: Sequence[InventoryFile]) -> Tuple[List[str], List[str]]:
    """Return (apps_lower_unique_sorted, warnings)."""
    base_dir = os.path.dirname(os.path.abspath(config_path))
    apps: List[str] = []
    warns: List[str] = []

    for item in inventory_files:
        inv_path = item.path if os.path.isabs(item.path) else os.path.join(base_dir, item.path)
        if not os.path.exists(inv_path):
            warns.append(f"Missing inventory file ({item.name}): {inv_path}")
            continue
        try:
            for row in parse_inventory_rows(item, inv_path):
                name = (row.get("app_name") or "").strip().lower()
                if name:
                    apps.append(name)
        except Exception as exc:
            warns.append(f"Failed to parse {inv_path}: {exc}")

    return sorted(set(apps)), warns


def tokenize_vendor_app(vendor: str, app: str) -> List[str]:
    raw_phrases = [vendor.strip(), app.strip()]
    tokens: List[str] = []

    def add_piece(s: str) -> None:
        s = s.strip().lower()
        if not s:
            return
        if s not in tokens:
            tokens.append(s)

    full = " ".join(p for p in raw_phrases if p).lower()
    if full:
        add_piece(full)
    for blob in raw_phrases:
        blob_l = blob.lower().strip()
        if not blob_l:
            continue
        parts = TOKEN_SPLIT.split(blob_l)
        for p in parts:
            if len(p) < 2:
                continue
            if len(p) < 3 and p not in SHORT_OK:
                continue
            if p in SKIP_TOKENS:
                continue
            add_piece(p)
        # Lightweight two-token phrases ("palo alto", "citrix workspace")
        clean = [x for x in parts if len(x) >= 2 and x not in SKIP_TOKENS]
        for i in range(len(clean) - 1):
            pair = f"{clean[i]} {clean[i + 1]}"
            if len(pair) >= 5:
                add_piece(pair)
    return tokens


def boost_inventory_seeds(url: str, vendor: str, app: str, seeds: List[str]) -> List[str]:
    """Heuristic extra keywords advisory URLs commonly need against Windows-style inventories."""

    def extend(extra: Sequence[str]) -> List[str]:
        return list(dict.fromkeys([s for s in seeds if s] + list(extra)))

    u = url.lower()
    vn = (vendor or "").lower()
    ap = (app or "").lower()

    if (
        "microsoft" in vn
        or "microsoft" in ap
        or "msrc.microsoft.com" in u
        or "learn.microsoft.com" in u
    ):
        return extend(
            [
                "microsoft",
                "windows",
                ".net",
                "kb",
                "office",
                "teams",
                "microsoft teams",
                "teams machine-wide installer",
                "outlook",
                "excel",
                "powerpoint",
                "onenote",
                "access",
                "skype",
                "onedrive",
                "defender",
                "intune",
                "azure",
                "power bi",
                "powerbi",
                "visual studio",
            ]
        )

    if "chromereleases.googleblog.com" in u or ("google" in vn and "chrome" in ap):
        return extend(["google chrome", "chrome", "google", "chromium"])

    if "firefox" in ap or "mozilla.org" in u:
        return extend(["firefox", "mozilla"])

    if "helpx.adobe.com" in u or "adobe" in vn:
        return extend(
            [
                "adobe",
                "acrobat",
                "reader",
                "photoshop",
                "illustrator",
                "indesign",
                "premiere",
                "lightroom",
                "creative cloud",
                "media encoder",
                "after effects",
            ]
        )

    if "support.apple.com" in u or "apple" in vn:
        return extend(["apple", "safari", "iphone mirroring", "xcode"])

    if "sec.cloudapps.cisco.com" in u or "cisco" in vn:
        return extend(["cisco", "webex", "anyconnect", "sd-wan"])

    if "citrix.com" in u:
        return extend(["citrix", "xenapp", "xendesktop", "citrix workspace"])

    if "dell.com" in u:
        return extend(["dell ", "dell inc", "dell technologies", "dell driver"])

    if "hp.com" in u:
        return extend(["hewlett-packard", "hewlett", "hp inc", "hp -", "hp driver"])

    if "oracle.com/security" in u or "oracle" in vn:
        return extend(["java ", "jre (", " jdk", "virtualbox", "zulu jdk", "azul zulu", "mysqlworkbench"])

    if "zoom.us" in u:
        return extend(["zoom workplace", "zoom"])

    return list(dict.fromkeys(seeds))


def keyword_hits(keyword: str, apps_lower: Sequence[str]) -> int:
    if not keyword:
        return 0
    kw = keyword.lower()
    return sum(1 for a in apps_lower if kw in a)


def suggest_keywords_for_urls(
    sources: Iterable,
    apps_lower: Sequence[str],
    max_kw: int = 18,
) -> Dict[str, Tuple[str, str, List[Tuple[str, int]]]]:
    """url -> (vendor_hint, primary_app_hint, [(kw, hits), ...])."""
    by_url: Dict[str, Tuple[str, str, Dict[str, int]]] = {}

    for src in sources:
        if getattr(src, "type", "html") != "html":
            continue
        url = (src.url or "").strip()
        if not url:
            continue
        vendor = (src.vendor or "").strip()
        app = (src.app or "").strip()
        seeds = boost_inventory_seeds(url, vendor, app, tokenize_vendor_app(vendor, app))
        if url not in by_url:
            by_url[url] = (vendor or app or "Unknown", app, {})

        merged = by_url[url][2]
        for kw in seeds:
            h = keyword_hits(kw, apps_lower)
            if h == 0:
                continue
            prev = merged.get(kw, 0)
            if h > prev:
                merged[kw] = h

    out: Dict[str, Tuple[str, str, List[Tuple[str, int]]]] = {}
    for url, (v, a, kmap) in by_url.items():
        ranked = sorted(kmap.items(), key=lambda kv: (-kv[1], len(kv[0])))
        trimmed = ranked[:max_kw]
        out[url] = (v, a, trimmed)
    return out


def existing_rule_by_url(mapping) -> Dict[str, List[str]]:
    out: Dict[str, List[str]] = {}
    for rule in getattr(mapping, "rules", []) or []:
        u = getattr(rule, "source_url", "") or ""
        if not u.strip():
            continue
        out[u.strip()] = list(getattr(rule, "match_keywords", []) or [])
    return out


def print_yaml_suggested(
    suggestions: Dict[str, Tuple[str, str, List[Tuple[str, int]]]],
    *,
    omit_empty_urls: bool = True,
    min_hit: int = 1,
) -> None:
    print("# --- Suggested inventory_source_mapping.rules (copy below into sources.yaml) ---")
    print("inventory_source_mapping:")
    print('  rules:')
    emitted = 0
    for url in sorted(suggestions):
        vendor, _, kws_hits = suggestions[url]
        kws = [k for k, h in kws_hits if h >= min_hit]
        if omit_empty_urls and not kws:
            continue
        emitted += 1
        vendor_esc = str(vendor).replace('"', '\\"')
        print(f'    - vendor: "{vendor_esc}"')
        print(f'      source_url: "{url}"')
        if not kws:
            print(f"      match_keywords: []")
        elif len(kws) == 1:
            print(f'      match_keywords: ["{kws[0].replace(chr(34), chr(92)+chr(34))}"]')
        else:
            print(f"      match_keywords:")
            for k in kws:
                escaped = str(k).replace('"', '\\"')
                print(f'        - "{escaped}"')
    if emitted == 0:
        print("    # No URL had matching keywords above min_hit for this inventory.")
    print("  # default_source_url: keep your existing CISA KEV CSV line")
    print("# --- End suggested block ---")


def main() -> int:
    load_env_defaults()
    config_arg = sys.argv[1].strip() if len(sys.argv) > 1 else os.getenv("SOURCES_FILE", "sources.yaml")
    patch_dir = os.path.dirname(os.path.abspath(__file__))
    config_path = config_arg if os.path.isabs(config_arg) else os.path.join(patch_dir, config_arg)

    if not os.path.isfile(config_path):
        print(f"[ERROR] Config not found: {config_path}", file=sys.stderr)
        return 1

    sources, inventory_files, mapping = load_sources_config(config_path)
    apps_unique, warns = collect_inventory_apps(config_path, inventory_files)

    print(f"[INFO] Config: {config_path}")
    print(f"[INFO] Inventory files: {len(inventory_files)}")
    print(f"[INFO] Unique inventory app names (lower): {len(apps_unique)}")
    for w in warns:
        print(f"[WARN] {w}")
    if not apps_unique:
        print("[ERROR] No inventory app names loaded; check paths and formats.", file=sys.stderr)
        return 1

    sugg = suggest_keywords_for_urls(sources, apps_unique)
    matched_markers = [False] * len(apps_unique)

    for url, (_, _, kh) in sugg.items():
        _ = url
        for kw, cnt in kh:
            if cnt < 1:
                continue
            for i, a in enumerate(apps_unique):
                if kw in a:
                    matched_markers[i] = True

    uncovered = [apps_unique[i] for i, m in enumerate(matched_markers) if not m]
    print(f"[INFO] Apps with no substring hit from suggested seed keywords: {len(uncovered)}")
    if uncovered:
        print("[INFO] Sample unmatched app names (add manual rules if these matter):")
        for line in uncovered[:25]:
            print(f"       - {line[:120]}")
        if len(uncovered) > 25:
            print(f"       ... +{len(uncovered) - 25} more")

    print()
    prev = existing_rule_by_url(mapping)
    print("[INFO] Compare to existing mapped URLs (overlap summary):")
    for url in sorted(prev):
        olds = set(prev[url])
        pair = sugg.get(url, ("", "", []))[2]
        new_set = set(k for k, h in pair if h >= 1)
        adds = sorted(new_set - olds)
        drops = sorted(olds - new_set)
        print(f"  {url}")
        print(f"    existing keywords: {len(olds)}  suggested-hit keywords: {len(new_set)}")
        if adds[:8]:
            print(f"    + add candidates: {adds[:8]}{' ...' if len(adds) > 8 else ''}")
        if drops[:8]:
            print(f"    - not auto-suggested now: {drops[:8]}{' ...' if len(drops) > 8 else ''}")

    print()
    print_yaml_suggested(sugg, omit_empty_urls=True, min_hit=1)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
