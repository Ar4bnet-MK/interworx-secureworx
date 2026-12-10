#!/usr/bin/env python3
"""
SecureWorx by MK — CVE Watch helper.

Live intel from sources (OSV + wordpress.org + dnf/yum updateinfo).
Does NOT download or mirror a full CVE database onto the server.
Caches query answers only (24h). Inventory is local filesystem + RPM metadata.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import ssl
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

DATA_DIR = Path("/var/lib/iworx-secureworx/cve")
OSV_CACHE = "osv_query_cache.json"
WP_STABLE_CACHE = "wp_stable_check_cache.json"
DNF_STAMP = "dnf_makecache.ts"
HOST_LAST = "host_cve_last.json"
SITE_LAST = "site_cve_last.json"
COMBINED_LAST = "cve_last.json"
REFRESH_LAST = "cve_refresh_last.json"

SITE_CVE_RULES = [
    {"product": "wordpress", "cve": "CVE-2024-31210", "severity": "high", "affected_below": "6.5.0",
     "title": "WordPress core XSS (pre-6.5)", "fix": "Update WordPress core to 6.5+"},
    {"product": "wordpress", "cve": "CVE-2022-21661", "severity": "high", "affected_below": "5.8.3",
     "title": "WordPress WP_Query SQL injection class", "fix": "Update WordPress core immediately"},
    {"product": "wordpress", "cve": "CVE-2019-9787", "severity": "critical", "affected_below": "5.1.1",
     "title": "WordPress comments XSS / privilege issues", "fix": "Update WordPress core"},
    {"product": "laravel", "cve": "CVE-2021-3129", "severity": "critical", "affected_below": "8.4.2",
     "title": "Laravel Ignition RCE (debug environments)", "fix": "Update laravel/framework; disable debug in production"},
    {"product": "laravel", "cve": "CVE-2024-52301", "severity": "high", "affected_below": "11.31.0",
     "title": "Laravel security advisory class (pre-11.31)", "fix": "Update laravel/framework via composer"},
    {"product": "laravel", "cve": "CVE-2025-27515", "severity": "high", "affected_below": "11.44.1",
     "title": "Laravel framework high severity (vendor advisory class)", "fix": "composer update laravel/framework"},
    {"product": "vbulletin", "cve": "CVE-2020-12720", "severity": "critical", "affected_below": "5.6.1",
     "title": "vBulletin SQL injection / RCE class", "fix": "Upgrade vBulletin to a patched 5.6.x+ release"},
    {"product": "vbulletin", "cve": "CVE-2019-17132", "severity": "critical", "affected_below": "5.5.4",
     "title": "vBulletin widgetConfig RCE", "fix": "Upgrade vBulletin urgently"},
    {"product": "vbulletin", "cve": "CVE-2023-25135", "severity": "critical", "affected_below": "5.6.9",
     "title": "vBulletin replaceAdTemplate RCE class", "fix": "Upgrade vBulletin to patched release"},
    {"product": "phpmyadmin", "cve": "CVE-2023-25727", "severity": "high", "affected_below": "5.2.1",
     "title": "phpMyAdmin XSS / security issues pre-5.2.1", "fix": "Update phpMyAdmin to 5.2.1+"},
    {"product": "phpmyadmin", "cve": "CVE-2022-0813", "severity": "high", "affected_below": "5.1.3",
     "title": "phpMyAdmin two-factor auth related issue", "fix": "Update phpMyAdmin"},
    {"product": "phpmyadmin", "cve": "CVE-2020-10804", "severity": "critical", "affected_below": "4.9.5",
     "title": "phpMyAdmin SQL injection", "fix": "Update or remove public phpMyAdmin"},
]


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def ensure_data_dir() -> None:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    try:
        os.chown(str(DATA_DIR), _iworx_uid(), _iworx_gid())
    except Exception:
        pass


def _iworx_uid() -> int:
    try:
        import pwd
        return pwd.getpwnam("iworx").pw_uid
    except Exception:
        return 0


def _iworx_gid() -> int:
    try:
        import grp
        return grp.getgrnam("iworx").gr_gid
    except Exception:
        return 0


def _save_json(name: str, data: Any) -> None:
    ensure_data_dir()
    path = DATA_DIR / name
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    tmp.replace(path)
    try:
        os.chown(str(path), _iworx_uid(), _iworx_gid())
        os.chmod(str(path), 0o640)
    except Exception:
        pass


def _which(cmd: str) -> str | None:
    for d in os.environ.get("PATH", "/usr/bin:/bin:/usr/sbin:/sbin").split(":"):
        p = Path(d) / cmd
        if p.is_file() and os.access(p, os.X_OK):
            return str(p)
    return None


def run_cmd(argv: list[str], timeout: int = 60) -> tuple[int, str, str]:
    import subprocess
    try:
        p = subprocess.run(
            argv, capture_output=True, text=True, timeout=timeout, check=False
        )
        return p.returncode, p.stdout or "", p.stderr or ""
    except Exception as exc:
        return 1, "", str(exc)[:200]


def _read_text_limited(path: Path, limit: int = 200_000) -> str:
    try:
        return path.read_bytes()[:limit].decode("utf-8", errors="ignore")
    except Exception:
        return ""


def _ver_norm(v: str) -> str:
    return re.sub(r"^[vV]", "", (v or "").strip())


def _ver_tuple(v: str) -> tuple:
    v = _ver_norm(v)
    parts = re.split(r"[^0-9]+", v)
    nums = []
    for p in parts:
        if p.isdigit():
            nums.append(int(p))
        if len(nums) >= 4:
            break
    return tuple(nums) if nums else (0,)


def _ver_lt(a: str, b: str) -> bool:
    return _ver_tuple(a) < _ver_tuple(b)


def _http_json(url: str, payload=None, timeout: int = 20):
    ctx = ssl.create_default_context()
    data = None
    headers = {"User-Agent": "SecureWorx-MK-CVE/0.2", "Accept": "application/json"}
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method="POST" if payload is not None else "GET")
    with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
        raw = resp.read().decode("utf-8", errors="ignore")
        return json.loads(raw or "{}")


def _cache_get(name: str, max_age_sec: int):
    path = DATA_DIR / name
    if not path.is_file():
        return None
    try:
        age = time.time() - path.stat().st_mtime
        if age > max_age_sec:
            return None
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return None


def _cache_put(name: str, data) -> None:
    try:
        _save_json(name, data)
    except Exception:
        pass


# ── Host package CVEs (vendor updateinfo — live from repos) ───────────────

def package_cve_scan(timeout: int = 45, refresh_meta: bool = False) -> dict:
    out: dict = {
        "ok": False,
        "engine": None,
        "cve_count": 0,
        "important": 0,
        "moderate": 0,
        "low": 0,
        "critical": 0,
        "advisory_count": 0,
        "items": [],
        "detail": "package manager updateinfo unavailable",
        "source": "dnf/yum updateinfo (vendor errata — not a local CVE DB)",
        "ts": utc_now(),
    }
    mgr = None
    for cand in ("dnf", "yum"):
        if _which(cand):
            mgr = cand
            break
    if not mgr:
        out["detail"] = "dnf/yum not found"
        return out
    out["engine"] = mgr

    ensure_data_dir()
    meta_stamp = DATA_DIR / DNF_STAMP
    need_meta = refresh_meta
    if not need_meta:
        try:
            if not meta_stamp.is_file() or (time.time() - meta_stamp.stat().st_mtime) >= 12 * 3600:
                need_meta = True
        except Exception:
            need_meta = True
    if need_meta:
        run_cmd([mgr, "makecache"], timeout=180)
        try:
            meta_stamp.write_text(utc_now(), encoding="utf-8")
        except Exception:
            pass

    raw = ""
    code = 1
    for cmd in ([mgr, "updateinfo", "list", "cves"], [mgr, "-C", "updateinfo", "list", "cves"]):
        code, raw, err = run_cmd(cmd, timeout=timeout)
        if code == 0:
            break
        out["detail"] = (err or raw or "updateinfo failed")[:160]
    if code != 0:
        return out

    def _rpm_name(nevra: str) -> str:
        """Best-effort package name from NEVRA (name-ver-rel.arch)."""
        nevra = (nevra or "").strip()
        if not nevra:
            return ""
        # Strip .arch
        base = nevra.rsplit(".", 1)[0] if "." in nevra else nevra
        m = re.match(r"^(.+)-([0-9][^-]*-[^-]+)$", base)
        if m:
            return m.group(1)
        m = re.match(r"^(.+)-([0-9].*)$", base)
        return m.group(1) if m else nevra

    cves: dict[str, dict] = {}
    for line in (raw or "").splitlines():
        s = line.strip()
        if not s.upper().startswith("CVE-"):
            continue
        parts = s.split()
        if len(parts) < 2:
            continue
        cve_id = parts[0].upper()
        sev = "unknown"
        for p in parts[1:]:
            pl = p.lower()
            if "critical" in pl:
                sev = "critical"
                break
            if "important" in pl:
                sev = "important"
                break
            if "moderate" in pl:
                sev = "moderate"
                break
            if "low" in pl:
                sev = "low"
                break
        pkg = parts[-1] if len(parts) >= 3 else ""
        name = _rpm_name(pkg)
        prev = cves.get(cve_id)
        rank = {"critical": 4, "important": 3, "moderate": 2, "low": 1, "unknown": 0}
        if not prev or rank.get(sev, 0) > rank.get(prev.get("severity", "unknown"), 0):
            fix_cmd = f"sudo {mgr} update {name}" if name else f"sudo {mgr} update"
            cves[cve_id] = {
                "id": cve_id,
                "severity": sev,
                "package": pkg,
                "package_name": name,
                "fix_package": pkg,
                "fix": f"Update {name} to {pkg}" if name and pkg else (f"Update {pkg}" if pkg else "Apply vendor security updates"),
                "fix_cmd": fix_cmd,
                "nvd": f"https://nvd.nist.gov/vuln/detail/{cve_id}",
            }

    adv_code, adv_out, _ = run_cmd([mgr, "-C", "updateinfo", "list", "--security"], timeout=timeout)
    if adv_code != 0:
        adv_code, adv_out, _ = run_cmd([mgr, "updateinfo", "list", "--security"], timeout=timeout)
    advisory_count = 0
    if adv_code == 0:
        for line in (adv_out or "").splitlines():
            t = line.strip()
            if t.startswith(("ALSA-", "RHSA-", "CESA-", "ELSA-")):
                advisory_count += 1

    items = sorted(
        cves.values(),
        key=lambda x: (
            -{"critical": 4, "important": 3, "moderate": 2, "low": 1, "unknown": 0}.get(x["severity"], 0),
            x["id"],
        ),
    )
    counts = {"critical": 0, "important": 0, "moderate": 0, "low": 0, "unknown": 0}
    for it in items:
        counts[it.get("severity", "unknown")] = counts.get(it.get("severity", "unknown"), 0) + 1

    # Group by package name → owner-facing recommended fixes (not CVE spam)
    by_name: dict[str, dict] = {}
    for it in items:
        name = (it.get("package_name") or it.get("package") or "unknown").strip() or "unknown"
        bucket = by_name.setdefault(name, {
            "package_name": name,
            "fix_package": it.get("fix_package") or it.get("package") or "",
            "fix_cmd": it.get("fix_cmd") or f"sudo {mgr} update {name}",
            "fix": "",
            "cve_count": 0,
            "critical": 0,
            "important": 0,
            "moderate": 0,
            "low": 0,
            "sample_cves": [],
        })
        bucket["cve_count"] += 1
        sev = it.get("severity") or "unknown"
        if sev in bucket:
            bucket[sev] += 1
        if len(bucket["sample_cves"]) < 5:
            bucket["sample_cves"].append(it.get("id"))
        # Prefer newest-looking fix package string (longest version often newer in this stream)
        fp = it.get("fix_package") or ""
        if fp and (not bucket["fix_package"] or fp > bucket["fix_package"]):
            bucket["fix_package"] = fp
            bucket["fix_cmd"] = it.get("fix_cmd") or bucket["fix_cmd"]
    fixes = []
    for bucket in by_name.values():
        name = bucket["package_name"]
        fp = bucket["fix_package"]
        samples = bucket.get("sample_cves") or []
        bucket["sample_cves_text"] = ", ".join(samples) + ("…" if bucket["cve_count"] > len(samples) else "")
        bucket["fix"] = (
            f"Run: {bucket['fix_cmd']}"
            + (f"  → installs {fp}" if fp else "")
            + f"  ({bucket['cve_count']} CVE(s) addressed)"
        )
        fixes.append(bucket)
    fixes.sort(key=lambda x: (-(x.get("critical", 0) + x.get("important", 0)), -x.get("cve_count", 0), x.get("package_name") or ""))

    out.update({
        "ok": True,
        "cve_count": len(items),
        "critical": counts["critical"],
        "important": counts["important"],
        "moderate": counts["moderate"],
        "low": counts["low"],
        "advisory_count": advisory_count,
        "fixes": fixes[:40],
        "items": items[:50],
        "detail": (
            f"{len(items)} outstanding CVE(s) via {mgr} updateinfo "
            f"(critical={counts['critical']}, important={counts['important']}, "
            f"moderate={counts['moderate']}, low={counts['low']}; "
            f"{advisory_count} security advisories; {len(fixes)} package fix group(s))"
            if items else f"no outstanding package CVEs in {mgr} updateinfo"
        ),
        "ts": utc_now(),
    })
    return out


# ── Site inventory (InterWorx DocumentRoots) ───────────────────────────────

def iworx_docroots() -> list[dict]:
    rows = []
    seen = set()
    conf_d = Path("/etc/httpd/conf.d")
    for conf in sorted(conf_d.glob("vhost_*.conf")):
        base = conf.name
        if base.endswith(".bak") or base == "vhost_000_defaults.conf":
            continue
        m = re.match(r"^vhost_(.+)\.conf$", base)
        if not m:
            continue
        domain = m.group(1)
        text = _read_text_limited(conf, 100_000)
        docs = re.findall(r"^\s*DocumentRoot\s+(\S+)", text, re.M)
        if not docs:
            continue
        docroot = docs[0].strip().strip("\"'")
        key = (domain, docroot)
        if key in seen:
            continue
        seen.add(key)
        rows.append({"domain": domain, "docroot": docroot})
    # Fallback: listaccounts + conventional html path
    if not rows:
        code, out, _ = run_cmd(["/home/interworx/bin/listaccounts.pex"], timeout=30)
        if code == 0:
            for line in out.splitlines():
                parts = line.split()
                if len(parts) >= 2:
                    user, domain = parts[0].strip(), parts[1].strip()
                    cand = Path(f"/home/{user}/{domain}/html")
                    if cand.is_dir():
                        rows.append({"domain": domain, "docroot": str(cand)})
    return rows


def _path_under_customer_home(path: Path) -> bool:
    """InterWorx often symlinks /home → /chroot/home; accept both forms."""
    try:
        logical = str(path)
        real = str(path.resolve())
    except Exception:
        logical = str(path)
        real = logical
    for s in (logical, real):
        if s.startswith("/home/") or s.startswith("/chroot/home/"):
            return True
    return False


def _app_roots_for_docroot(docroot: Path) -> list[Path]:
    """
    Candidate app roots for one DocumentRoot.
    Only docroot + immediate parent when docroot is public/ — avoids false hits from
    climbing into sibling apps under a shared /html tree (InterWorx multi-project hosts).
    """
    roots: list[Path] = []
    seen = set()
    candidates = [docroot]
    if docroot.name in {"public", "httpdocs", "public_html", "www"}:
        candidates.append(docroot.parent)
    for cand in candidates:
        if cand is None or not cand.is_dir() or not _path_under_customer_home(cand):
            continue
        try:
            key = str(cand.resolve())
        except Exception:
            key = str(cand)
        if key in seen:
            continue
        seen.add(key)
        roots.append(cand)
    return roots


def _composer_pkg_version(lock_path: Path, name: str) -> str | None:
    try:
        data = json.loads(_read_text_limited(lock_path, 2_000_000) or "{}")
    except Exception:
        return None
    for pkg in data.get("packages") or []:
        if isinstance(pkg, dict) and pkg.get("name") == name:
            return _ver_norm(str(pkg.get("version") or ""))
    return None


def _detect_wordpress(root: Path) -> dict | None:
    ver_file = root / "wp-includes" / "version.php"
    cfg = root / "wp-config.php"
    if not ver_file.is_file() and not cfg.is_file():
        return None
    version = "unknown"
    text = _read_text_limited(ver_file) if ver_file.is_file() else ""
    m = re.search(r"\$wp_version\s*=\s*'([^']+)'", text)
    if m:
        version = m.group(1)
    return {
        "app": "wordpress",
        "label": "WordPress",
        "version": version,
        "path": str(root),
    }


def _detect_laravel(root: Path) -> dict | None:
    lock = root / "composer.lock"
    artisan = root / "artisan"
    if not lock.is_file() and not artisan.is_file():
        return None
    version = "unknown"
    if lock.is_file():
        version = _composer_pkg_version(lock, "laravel/framework") or "unknown"
    if version == "unknown":
        if artisan.is_file() and lock.is_file():
            if _composer_pkg_version(lock, "laravel/framework") is None:
                cj = _read_text_limited(root / "composer.json", 50_000)
                if "laravel/framework" not in cj:
                    return None
        elif artisan.is_file() and not lock.is_file():
            pass
        elif lock.is_file():
            if "laravel/framework" not in _read_text_limited(lock, 50_000):
                return None
        else:
            return None
    return {
        "app": "laravel",
        "label": "Laravel",
        "version": version,
        "path": str(root),
    }


def _detect_vbulletin(root: Path) -> dict | None:
    candidates = [
        root / "includes" / "version.php",
        root / "core" / "includes" / "version.php",
        root / "upload" / "includes" / "version.php",
    ]
    found = next((c for c in candidates if c.is_file()), None)
    markers = any(
        (root / m).exists()
        for m in ("vbulletin.php", "includes/vbulletin.php", "admincp", "vb")
    )
    if not found and not markers:
        return None
    version = "unknown"
    if found:
        text = _read_text_limited(found)
        m = re.search(r"\$vbulletin[_a-z]*version\s*=\s*'([^']+)'", text, re.I)
        if not m:
            m = re.search(r"FILE_VERSIONS.*?['\"]([0-9]+\.[0-9]+(?:\.[0-9]+)?)['\"]", text)
        if not m:
            m = re.search(r"['\"]([0-9]+\.[0-9]+\.[0-9]+)['\"]", text)
        if m:
            version = m.group(1)
    return {
        "app": "vbulletin",
        "label": "vBulletin",
        "version": version,
        "path": str(root),
    }


def _detect_phpmyadmin(root: Path) -> dict | None:
    markers = [
        root / "libraries" / "classes" / "Config.php",
        root / "libraries" / "Config.php",
        root / "doc" / "html" / "index.html",
    ]
    if not (root / "index.php").is_file():
        return None
    looks = any(m.exists() for m in markers) or (root / "themes").is_dir()
    if not looks:
        # package.json / composer name
        raw = _read_text_limited(root / "package.json", 20_000) + _read_text_limited(root / "composer.json", 20_000)
        if "phpmyadmin" not in raw.lower():
            return None
    version = "unknown"
    for cand in (
        root / "libraries" / "classes" / "Version.php",
        root / "libraries" / "Config.php",
        root / "package.json",
        root / "README",
    ):
        if not cand.is_file():
            continue
        text = _read_text_limited(cand, 30_000)
        m = re.search(r"VERSION\s*=\s*'([^']+)'", text)
        if not m:
            m = re.search(r'"version"\s*:\s*"([^"]+)"', text)
        if not m:
            m = re.search(r"Version\s+([0-9]+\.[0-9]+\.[0-9]+)", text)
        if m:
            version = m.group(1)
            break
    return {
        "app": "phpmyadmin",
        "label": "phpMyAdmin",
        "version": version,
        "path": str(root),
    }


# ── Live CVE intel (OSV + wordpress.org + embedded rules) ──────────────────

def _osv_severity(vuln: dict) -> str:
    db = vuln.get("database_specific") or {}
    sev = str(db.get("severity") or "").lower().strip()
    sev_map = {
        "critical": "critical",
        "high": "high",
        "moderate": "medium",
        "medium": "medium",
        "low": "low",
    }
    if sev in sev_map:
        return sev_map[sev]
    best = 0.0
    for s in vuln.get("severity") or []:
        if not isinstance(s, dict):
            continue
        score = s.get("score")
        try:
            if isinstance(score, (int, float)):
                best = max(best, float(score))
            elif isinstance(score, str) and score.replace(".", "", 1).isdigit():
                best = max(best, float(score))
        except Exception:
            pass
    if best >= 9.0:
        return "critical"
    if best >= 7.0:
        return "high"
    if best >= 4.0:
        return "medium"
    if best > 0:
        return "low"
    return "medium"


def _osv_query(ecosystem: str, name: str, version: str) -> list[dict]:
    version = _ver_norm(version)
    if not version or version == "unknown":
        return []
    cache_key = f"{ecosystem}:{name}@{version}"
    blob = _cache_get(OSV_CACHE, 86400) or {"queries": {}, "ts": utc_now()}
    if not isinstance(blob, dict):
        blob = {"queries": {}}
    queries = blob.setdefault("queries", {})
    if cache_key in queries and isinstance(queries[cache_key], list):
        return queries[cache_key]
    hits = []
    try:
        data = _http_json(
            "https://api.osv.dev/v1/query",
            payload={"package": {"name": name, "ecosystem": ecosystem}, "version": version},
            timeout=20,
        )
        for vuln in data.get("vulns") or []:
            if not isinstance(vuln, dict):
                continue
            sev = _osv_severity(vuln)
            if sev not in {"critical", "high"}:
                continue
            aliases = [str(a) for a in (vuln.get("aliases") or [])]
            cve = next((a for a in aliases if a.upper().startswith("CVE-")), None) or str(vuln.get("id") or "")
            hits.append({
                "cve": cve,
                "severity": sev,
                "title": (vuln.get("summary") or vuln.get("id") or "")[:160],
                "fix": f"Update {name} to a non-affected release",
                "source": "osv",
                "nvd": (
                    f"https://nvd.nist.gov/vuln/detail/{cve}"
                    if cve.upper().startswith("CVE-")
                    else f"https://osv.dev/vulnerability/{vuln.get('id')}"
                ),
            })
    except Exception:
        hits = []
    queries[cache_key] = hits
    blob["ts"] = utc_now()
    if len(queries) > 500:
        blob["queries"] = dict(list(queries.items())[-400:])
    _cache_put(OSV_CACHE, blob)
    return hits


def _wordpress_stable_status(version: str) -> dict:
    version = _ver_norm(version)
    out = {"status": None, "source": "wordpress.org/core/stable-check"}
    if not version or version == "unknown":
        return out
    data = _cache_get(WP_STABLE_CACHE, 86400)
    if not isinstance(data, dict) or not data.get("map"):
        try:
            raw = _http_json("https://api.wordpress.org/core/stable-check/1.0/", timeout=20)
            if not isinstance(raw, dict):
                raw = {}
            data = {"map": raw, "ts": utc_now()}
            _cache_put(WP_STABLE_CACHE, data)
        except Exception as exc:
            data = {"map": {}, "ts": utc_now(), "error": str(exc)[:120]}
            _cache_put(WP_STABLE_CACHE, data)
    out["status"] = (data.get("map") or {}).get(version)
    return out


def _osv_for_product(product: str, version: str) -> list[dict]:
    mapping = {
        "laravel": ("Packagist", "laravel/framework"),
        "phpmyadmin": ("Packagist", "phpmyadmin/phpmyadmin"),
    }
    if product not in mapping:
        return []
    eco, name = mapping[product]
    return _osv_query(eco, name, version)


def _match_cves(product: str, version: str) -> list[dict]:
    if not version or version == "unknown":
        return []
    out = []
    for rule in SITE_CVE_RULES:
        if rule.get("product") != product:
            continue
        below = rule.get("affected_below")
        if not below:
            continue
        min_a = rule.get("min_affected")
        if min_a and _ver_lt(version, str(min_a)):
            continue
        if _ver_lt(version, str(below)):
            sev = str(rule.get("severity") or "high").lower()
            if sev not in {"critical", "high"}:
                continue
            out.append({
                "cve": rule.get("cve"),
                "severity": sev,
                "title": rule.get("title"),
                "fix": rule.get("fix"),
                "affected_below": below,
                "source": "rules",
                "nvd": f"https://nvd.nist.gov/vuln/detail/{rule.get('cve')}",
            })
    for hit in _osv_for_product(product, version):
        out.append(hit)
    if product == "wordpress":
        st = _wordpress_stable_status(version)
        status = st.get("status")
        if status == "insecure":
            out.append({
                "cve": "WP-CORE-INSECURE",
                "severity": "critical",
                "title": f"WordPress {version} marked insecure by wordpress.org",
                "fix": "Update WordPress core to the latest secure release",
                "source": "wordpress.org",
                "nvd": "https://wordpress.org/download/releases/",
            })
        elif status == "outdated":
            out.append({
                "cve": "WP-CORE-OUTDATED",
                "severity": "high",
                "title": f"WordPress {version} is outdated (wordpress.org stable-check)",
                "fix": "Update WordPress core",
                "source": "wordpress.org",
                "nvd": "https://wordpress.org/download/releases/",
            })
    seen = set()
    uniq = []
    for h in out:
        key = (str(h.get("cve")), str(h.get("title")))
        if key in seen:
            continue
        seen.add(key)
        uniq.append(h)
    return uniq


def site_cve_scan() -> dict:
    domains = iworx_docroots()
    sites = []
    findings = []
    detectors = (_detect_wordpress, _detect_laravel, _detect_vbulletin, _detect_phpmyadmin)

    for row in domains:
        domain = row["domain"]
        docroot = Path(row["docroot"])
        site = {"domain": domain, "docroot": str(docroot), "apps": []}
        if not docroot.is_dir():
            site["error"] = "docroot missing"
            sites.append(site)
            continue
        seen_apps = set()
        for root in _app_roots_for_docroot(docroot):
            for det in detectors:
                try:
                    app = det(root)
                except Exception:
                    app = None
                if not app:
                    continue
                key = (app["app"], app.get("path"))
                if key in seen_apps:
                    continue
                seen_apps.add(key)
                site["apps"].append(app)
                for hit in _match_cves(app["app"], str(app.get("version") or "")):
                    findings.append({
                        "domain": domain,
                        "app": app["app"],
                        "label": app.get("label"),
                        "version": app.get("version"),
                        "cve": hit.get("cve"),
                        "severity": hit.get("severity"),
                        "title": hit.get("title"),
                        "fix": hit.get("fix"),
                        "path": app.get("path"),
                        "nvd": hit.get("nvd"),
                        "source": hit.get("source") or "auto",
                    })
        sites.append(site)

    rank = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    findings.sort(key=lambda x: (rank.get(str(x.get("severity")), 9), str(x.get("domain")), str(x.get("cve") or "")))
    crit = sum(1 for f in findings if f.get("severity") == "critical")
    high = sum(1 for f in findings if f.get("severity") == "high")
    apps_n = sum(len(s.get("apps") or []) for s in sites)

    return {
        "ok": True,
        "product": "SecureWorx",
        "scan": "site_cve_watch",
        "note": (
            "Local InterWorx inventory + live CVE intel (OSV + wordpress.org). "
            "No CVE database is mirrored onto this server. Not a remote exploit pentest."
        ),
        "cve_intel": {
            "osv": True,
            "wordpress_stable_check": True,
            "embedded_rules": True,
            "cache_ttl_hours": 24,
            "auto_refresh": "cron every 4h → cve-refresh (live queries + answer cache only)",
        },
        "summary": {
            "domains": len(sites),
            "apps": apps_n,
            "findings": len(findings),
            "critical": crit,
            "high": high,
        },
        "findings": findings[:500],
        "sites": sites,
        "ts": utc_now(),
    }


def combined_scan(refresh_meta: bool = False) -> dict:
    host = package_cve_scan(refresh_meta=refresh_meta)
    site = site_cve_scan()
    _save_json(HOST_LAST, host)
    _save_json(SITE_LAST, site)
    host_hi = int(host.get("critical") or 0) + int(host.get("important") or 0)
    site_hi = int((site.get("summary") or {}).get("critical") or 0) + int((site.get("summary") or {}).get("high") or 0)
    out = {
        "ok": bool(host.get("ok")) and bool(site.get("ok")),
        "product": "SecureWorx by MK",
        "version": "0.2.3",
        "mode": "live-from-source",
        "note": "No full CVE DB on disk. Host uses vendor updateinfo; sites query OSV/wordpress.org.",
        "host": host,
        "site": site,
        "summary": {
            "host_cves": int(host.get("cve_count") or 0),
            "host_high": host_hi,
            "site_findings": int((site.get("summary") or {}).get("findings") or 0),
            "site_high": site_hi,
            "urgent": host_hi + site_hi,
        },
        "ts": utc_now(),
    }
    _save_json(COMBINED_LAST, out)
    return out


def cmd_scan(_: argparse.Namespace) -> int:
    out = combined_scan(refresh_meta=False)
    print(json.dumps(out, indent=2))
    return 0 if out.get("ok") else 1


def cmd_refresh(args: argparse.Namespace) -> int:
    force = bool(getattr(args, "force", False))
    if force:
        for name in (OSV_CACHE, WP_STABLE_CACHE, DNF_STAMP):
            try:
                (DATA_DIR / name).unlink(missing_ok=True)  # type: ignore[arg-type]
            except TypeError:
                p = DATA_DIR / name
                if p.exists():
                    p.unlink()
            except Exception:
                pass
    # Warm WP stable-check map from source
    wp_ok = True
    wp_err = None
    try:
        raw = _http_json("https://api.wordpress.org/core/stable-check/1.0/", timeout=20)
        _cache_put(WP_STABLE_CACHE, {"map": raw if isinstance(raw, dict) else {}, "ts": utc_now()})
    except Exception as exc:
        wp_ok = False
        wp_err = str(exc)[:160]

    out = combined_scan(refresh_meta=True)
    result = {
        "ok": bool(out.get("ok")),
        "action": "cve-refresh",
        "wordpress_stable_check": {"ok": wp_ok, "error": wp_err},
        "osv": {"enabled": True, "note": "Queried live per detected package version; answers cached 24h"},
        "host_updateinfo": {"engine": (out.get("host") or {}).get("engine"), "ok": (out.get("host") or {}).get("ok")},
        "summary": out.get("summary"),
        "ts": utc_now(),
        "note": "Refreshed live sources only — no CVE database downloaded to this server",
    }
    _save_json(REFRESH_LAST, result)
    print(json.dumps(result, indent=2))
    return 0 if result.get("ok") else 1


def main() -> int:
    ap = argparse.ArgumentParser(description="SecureWorx CVE Watch (live-from-source)")
    sub = ap.add_subparsers(dest="cmd")
    p_scan = sub.add_parser("scan", help="Host errata + site CVE match")
    p_scan.set_defaults(func=cmd_scan)
    p_ref = sub.add_parser("refresh", help="Refresh live caches + rescan (cron every 4h)")
    p_ref.add_argument("--force", action="store_true", help="Drop answer caches first")
    p_ref.set_defaults(func=cmd_refresh)
    args = ap.parse_args()
    if not getattr(args, "func", None):
        ap.print_help()
        return 2
    ensure_data_dir()
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
