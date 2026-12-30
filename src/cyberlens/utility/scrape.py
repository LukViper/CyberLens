from __future__ import annotations

import csv
import html
import io
import json
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from html.parser import HTMLParser
from typing import Callable

from cyberlens.utility.schema import DeviceIdentity, Incident, Solution

USER_AGENT = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 CyberLensDeviceUtility/0.2"
)
Fetcher = Callable[[str], str]


class _DDGParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.results: list[dict[str, str]] = []
        self._in_title = False
        self._in_snippet = False
        self._href = ""
        self._title: list[str] = []
        self._snippet: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        ad = {k: v or "" for k, v in attrs}
        classes = ad.get("class", "")
        if tag == "a" and ("result__a" in classes or ad.get("rel") == "nofollow"):
            href = _unwrap_ddg(ad.get("href", ""))
            if href.startswith("http"):
                self._in_title = True
                self._href = href
                self._title = []
        elif tag in {"a", "td", "div"} and ("result__snippet" in classes or "result-snippet" in classes):
            self._in_snippet = True
            self._snippet = []

    def handle_endtag(self, tag: str) -> None:
        if tag == "a" and self._in_title:
            title = html.unescape("".join(self._title)).strip()
            if title and self._href:
                self.results.append({"title": title, "url": self._href, "snippet": ""})
            self._in_title = False
        if tag in {"a", "td", "div"} and self._in_snippet:
            snippet = html.unescape("".join(self._snippet)).strip()
            if self.results and snippet:
                self.results[-1]["snippet"] = snippet
            self._in_snippet = False

    def handle_data(self, data: str) -> None:
        if self._in_title:
            self._title.append(data)
        elif self._in_snippet:
            self._snippet.append(data)


def _unwrap_ddg(href: str) -> str:
    if href.startswith("//"):
        href = "https:" + href
    parsed = urllib.parse.urlparse(href)
    qs = urllib.parse.parse_qs(parsed.query)
    if "uddg" in qs:
        return qs["uddg"][0]
    return href


def default_fetch(url: str, timeout: float = 12.0) -> str:
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": USER_AGENT,
            "Accept": "text/html,application/json,text/csv;q=0.9,*/*;q=0.8",
        },
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read(500_000)
        charset = resp.headers.get_content_charset() or "utf-8"
        return raw.decode(charset, "replace")


def parse_search_html(page: str) -> list[dict[str, str]]:
    parser = _DDGParser()
    try:
        parser.feed(page)
    except Exception:
        return []
    out: list[dict[str, str]] = []
    seen: set[str] = set()
    for row in parser.results:
        url = row.get("url") or ""
        if not url or url in seen or "duckduckgo.com" in url:
            continue
        seen.add(url)
        out.append(row)
    if out:
        return out[:8]
    for m in re.finditer(r'<a[^>]+href="(https?://[^"]+)"[^>]*>(.*?)</a>', page, re.I | re.S):
        url = html.unescape(m.group(1))
        title = re.sub(r"<[^>]+>", "", m.group(2))
        title = html.unescape(title).strip()
        if not title or url in seen or "duckduckgo.com" in url:
            continue
        seen.add(url)
        out.append({"title": title[:180], "url": url, "snippet": ""})
        if len(out) >= 8:
            break
    return out


def parse_bugzilla_csv(text: str) -> list[dict[str, str]]:
    rows: list[dict[str, str]] = []
    sample = text.lstrip()
    if not sample.lower().startswith("bug_id"):
        return rows
    reader = csv.DictReader(io.StringIO(text))
    for row in reader:
        bug_id = (row.get("bug_id") or "").strip()
        title = (row.get("short_desc") or "").strip()
        if not bug_id or not title:
            continue
        product = (row.get("product") or "").strip()
        component = (row.get("component") or "").strip()
        status = (row.get("bug_status") or "").strip()
        snippet = " ".join(x for x in (product, component, status, title) if x)
        rows.append(
            {
                "title": title[:180],
                "url": f"https://bugzilla.redhat.com/show_bug.cgi?id={bug_id}",
                "snippet": snippet[:300],
            }
        )
        if len(rows) >= 6:
            break
    return rows


def parse_github_issues(text: str) -> list[dict[str, str]]:
    try:
        payload = json.loads(text)
    except json.JSONDecodeError:
        return []
    rows: list[dict[str, str]] = []
    for item in payload.get("items") or []:
        title = (item.get("title") or "").strip()
        url = (item.get("html_url") or "").strip()
        body = (item.get("body") or "").strip().replace("\r", " ")
        if not title or not url:
            continue
        rows.append({"title": title[:180], "url": url, "snippet": body[:280]})
        if len(rows) >= 6:
            break
    return rows


def parse_stackexchange(text: str) -> list[dict[str, str]]:
    try:
        payload = json.loads(text)
    except json.JSONDecodeError:
        return []
    rows: list[dict[str, str]] = []
    for item in payload.get("items") or []:
        title = html.unescape(item.get("title") or "").strip()
        url = (item.get("link") or "").strip()
        snippet = html.unescape(re.sub(r"<[^>]+>", " ", item.get("excerpt") or item.get("body") or ""))
        snippet = " ".join(snippet.split())
        if not title or not url:
            continue
        rows.append({"title": title[:180], "url": url, "snippet": snippet[:280]})
        if len(rows) >= 6:
            break
    return rows


def parse_launchpad_html(page: str) -> list[dict[str, str]]:
    rows: list[dict[str, str]] = []
    seen: set[str] = set()
    for m in re.finditer(r'href="(https://bugs\.launchpad\.net/[^"]+/\+bug/\d+)"[^>]*>(.*?)</a>', page, re.I | re.S):
        url = m.group(1)
        title = html.unescape(re.sub(r"<[^>]+>", "", m.group(2))).strip()
        if not title or url in seen:
            continue
        seen.add(url)
        rows.append({"title": title[:180], "url": url, "snippet": title})
        if len(rows) >= 6:
            break
    return rows


_GENERIC_TOKENS = {
    "crash",
    "fail",
    "failed",
    "failure",
    "error",
    "linux",
    "windows",
    "driver",
    "update",
    "kernel",
    "application",
    "service",
    "fedora",
    "ubuntu",
    "debian",
    "version",
    "triggered",
}


def _culprit_token(incident: Incident) -> str:
    return incident.culprit.split("(")[0].strip()


def _short_queries(incident: Incident, device: DeviceIdentity) -> list[str]:
    culprit = _culprit_token(incident)
    distro = device.distro_id or device.os_name or device.os_family
    os_phrase = " ".join(x for x in (device.os_name or distro, device.os_version) if x)
    crash_word = "crash" if incident.severity == "crash" else incident.kind.replace("_", " ")
    specific = " ".join(x for x in (culprit, crash_word, device.model, os_phrase, incident.culprit_version) if x)
    broad = " ".join(x for x in (culprit, crash_word, distro) if x)
    fallback = None
    if "nvidia" in culprit.lower() or incident.kind in {"nvidia_driver", "driver_mismatch"}:
        fallback = " ".join(x for x in ("nvidia", distro) if x)
    out: list[str] = []
    seen: set[str] = set()
    for q in (specific, broad, fallback):
        if not q:
            continue
        key = q.lower().strip()
        if key and key not in seen:
            seen.add(key)
            out.append(q.strip()[:180])
    return out


def _relevance_tokens(incident: Incident, device: DeviceIdentity) -> list[str]:
    blob = " ".join(
        x
        for x in (
            _culprit_token(incident),
            incident.kind.replace("_", " "),
            incident.culprit_version,
            device.model,
            device.bios_version,
        )
        if x
    )
    tokens: list[str] = []
    for tok in re.findall(r"[A-Za-z0-9_.+-]{4,}", blob):
        low = tok.lower()
        if low in _GENERIC_TOKENS or low.isdigit():
            continue
        if low not in tokens:
            tokens.append(low)
    if "nvidia" in incident.culprit.lower() or incident.kind in {"nvidia_driver", "driver_mismatch"}:
        tokens.append("nvidia")
        tokens.append("uvm")
    return tokens


def _word_in(hay: str, tok: str) -> bool:
    return re.search(rf"(?<![a-z0-9]){re.escape(tok)}(?![a-z0-9])", hay) is not None


def _is_relevant(row: dict[str, str], tokens: list[str], culprit: str) -> bool:
    hay = f"{row.get('title', '')} {row.get('url', '')}".lower()
    culprit_tok = re.sub(r"[^a-z0-9_.+-]+", "", culprit.lower().split()[0] if culprit else "")
    if culprit_tok and len(culprit_tok) >= 3:
        if _word_in(hay, culprit_tok):
            return True
        if "nvidia" in culprit_tok and _word_in(hay, "nvidia"):
            return True
        return False
    if not tokens:
        return True
    return any(_word_in(hay, tok) for tok in tokens)


def _clean_snippet(text: str) -> str:
    text = re.sub(r"[#*_`>]+", " ", text or "")
    text = " ".join(text.split())
    return text[:220]


def _source_urls(query: str, device: DeviceIdentity) -> list[tuple[str, str]]:
    q = urllib.parse.quote_plus(query)
    urls: list[tuple[str, str]] = []
    distro = (device.distro_id or "").lower()
    if distro in {"fedora", "rhel", "centos"} or (device.os_family == "linux" and not distro):
        urls.append(("bugzilla", f"https://bugzilla.redhat.com/buglist.cgi?quicksearch={q}&ctype=csv"))
    if distro in {"ubuntu", "debian"}:
        urls.append(("launchpad", f"https://bugs.launchpad.net/bugs/+bugs?field.searchtext={q}"))
        urls.append(("askubuntu", f"https://askubuntu.com/search?q={q}"))
    if device.os_family == "windows":
        urls.append(("superuser", "https://api.stackexchange.com/2.3/search/excerpts?" + urllib.parse.urlencode({
            "order": "desc", "sort": "relevance", "q": query, "site": "superuser", "pagesize": 5
        })))
        urls.append(("learn", f"https://learn.microsoft.com/en-us/search/?terms={q}"))
    else:
        urls.append(("unix", "https://api.stackexchange.com/2.3/search/excerpts?" + urllib.parse.urlencode({
            "order": "desc", "sort": "relevance", "q": query, "site": "unix", "pagesize": 5
        })))
    github_q = f"{query} is:issue"
    urls.append(("github", "https://api.github.com/search/issues?" + urllib.parse.urlencode({"q": github_q, "per_page": 5})))
    urls.append(("ddg", f"https://html.duckduckgo.com/html/?q={q}"))
    return urls


def _parse_source(kind: str, body: str) -> list[dict[str, str]]:
    if kind == "bugzilla":
        return parse_bugzilla_csv(body)
    if kind == "github":
        return parse_github_issues(body)
    if kind in {"unix", "superuser"}:
        return parse_stackexchange(body)
    if kind == "launchpad":
        return parse_launchpad_html(body) or parse_search_html(body)
    return parse_search_html(body)


def _rank_incidents(incidents: list[Incident]) -> list[Incident]:
    sev = {"crash": 0, "discrepancy": 1, "warning": 2}
    return sorted(
        incidents,
        key=lambda i: (
            0 if i.culprit_component in {"gpu", "kernel"} or "nvidia" in i.culprit.lower() else 1,
            sev.get(i.severity, 9),
            -i.count,
        ),
    )


def scrape_solutions(
    incidents: list[Incident],
    device: DeviceIdentity,
    *,
    fetcher: Fetcher | None = None,
    max_incidents: int = 5,
    pause_seconds: float = 0.8,
    warnings: list[str] | None = None,
) -> None:
    notes = warnings if warnings is not None else []
    fetch = fetcher or default_fetch
    # OOM kills are explained by local memory use, and their process names may be private.
    for incident in [i for i in _rank_incidents(incidents) if i.kind != "oom_kill"][:max_incidents]:
        found: list[dict[str, str]] = []
        attempted = 0
        tokens = _relevance_tokens(incident, device)
        for query in _short_queries(incident, device)[:3]:
            for kind, url in _source_urls(query, device):
                attempted += 1
                try:
                    body = fetch(url)
                except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
                    notes.append(f"web lookup failed for {incident.incident_id} ({kind}): {exc}")
                    continue
                found.extend(
                    row
                    for row in _parse_source(kind, body)
                    if _is_relevant(row, tokens, _culprit_token(incident))
                )
                if pause_seconds:
                    time.sleep(pause_seconds)
                if len(found) >= 4:
                    break
            if len(found) >= 4:
                break
        uniq: list[dict[str, str]] = []
        seen: set[str] = set()
        for row in found:
            url = row.get("url") or ""
            if not url or url in seen:
                continue
            seen.add(url)
            uniq.append(row)
        incident.web_sources = uniq[:6]
        if not uniq:
            notes.append(
                f"No web reports were retrieved for {incident.incident_id} after {attempted} lookups."
            )
        for row in uniq[:6]:
            title = _clean_snippet(row.get("title") or row["url"])
            text = (
                f"Review this report for a matching {device.model or 'device'} / "
                f"{device.os_version or 'OS'} case: {title}"
            )
            incident.solutions.append(Solution(text=text, source="web", url=row["url"], title=title))
