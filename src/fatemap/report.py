"""Terminal, Markdown, HTML and JSON reports. All output passes through the redactor."""

from __future__ import annotations

import copy
import html
import re
from typing import Any

from rich.console import Console
from rich.markup import escape
from rich.table import Table

from .chains import chain_label
from .graph import is_validator, pct, short, visibility
from .redact import Redactor, map_strings, md_escape, md_unescape, one_line

LEVEL_ORDER = ["CONFIRMED", "STRONG", "INFERRED", "INFO", "OPAQUE", "UNKNOWN"]
LEVEL_STYLE = {"CONFIRMED": "bold red", "STRONG": "red", "INFERRED": "yellow",
               "INFO": "cyan", "OPAQUE": "magenta", "UNKNOWN": "dim"}


def shareable(snapshot: dict[str, Any], show_hosts: bool) -> dict[str, Any]:
    """Copy of the snapshot fit for sharing: endpoint hostnames removed unless asked.

    IP addresses stay: front-door DNS addresses and backend gossip IPs are public
    facts about the vendor, and they are the evidence behind the findings.
    Secrets are scrubbed separately by the Redactor.
    """
    # Cleaned again here: a snapshot can be old, or come from someone else.
    s = map_strings(copy.deepcopy(snapshot), one_line, keys=True)
    if show_hosts:
        return s
    names = [ep["name"].lower() for ep in s.get("endpoints", [])]
    hosts = set()
    for ep in s.get("endpoints", []):
        fd = ep.get("front_door") or {}
        hosts |= {h.lower() for h in [ep.pop("host", None), (ep.get("ws") or {}).pop("host", None), *(fd.pop("cname", None) or [])] if h}
    # Providers echo hostnames in error pages. A host the user chose as an endpoint name stays.
    hosts = {h for h in hosts if not any(h in n for n in names)}
    if not hosts:
        return s
    host_re = re.compile("|".join(re.escape(h) for h in sorted(hosts, key=len, reverse=True)), re.I)

    def hide(obj: Any) -> Any:
        if isinstance(obj, str):
            return host_re.sub("(host hidden)", obj)
        if isinstance(obj, list):
            return [hide(x) for x in obj]
        if isinstance(obj, dict):
            return {k: hide(v) for k, v in obj.items()}
        return obj

    return hide(s)


def _sorted_findings(snapshot: dict) -> list[dict]:
    return sorted(snapshot.get("findings", []), key=lambda f: LEVEL_ORDER.index(f["level"]) if f["level"] in LEVEL_ORDER else 99)


def _backend_cell(i: dict) -> str:
    b = i.get("backend") or {}
    if i.get("in_cluster", False) is None:
        return "unknown (no public node list available)"
    if not i.get("in_cluster"):
        return "not in public node list (hidden)"
    if not b.get("asn"):
        return f"{i.get('gossip_ip') or '?'}  ASN unknown"
    loc = ", ".join(x for x in (b.get("city"), b.get("country")) if x)
    return f"{i.get('gossip_ip')}  AS{b['asn']} {b.get('org') or ''}{'  ' + loc if loc else ''}  [{i.get('location_label')}]" \
           + (" (a staked validator's address)" if is_validator(i) else "")


def _front_cell(ep: dict) -> str:
    fd = ep.get("front_door") or {}
    if not fd.get("asns"):
        return "unresolved"
    asns = ", ".join(f"AS{a}" for a in fd["asns"])
    org = fd.get("org") or ""
    if fd.get("cdn_front"):
        note = "CDN front" if visibility(ep) == "VISIBLE" else "CDN front, origin hidden"
        return f"{org} {asns} ({note})".strip()
    return f"{org} {asns}".strip()


def _err_cell(ep: dict) -> str:
    if ep["status"] == "wrong_chain":
        return "answers for another chain"
    err = (ep.get("errors") or [{}])[0]
    msg = err.get("message") or ""
    status = f"HTTP {err['http_status']} " if err.get("http_status") else ""
    return f"refused: {status}{msg}".strip()[:90]


def _latency_cell(i: dict) -> str:
    ms = i.get("median_latency_ms")
    return f"{ms:.0f} ms" if isinstance(ms, (int, float)) else "-"


def score_value(value: float | None) -> str:
    return "none" if value is None else f"{value} / 100"


def _score_line(sc: dict) -> tuple[str, str]:
    if sc["value"] is None:
        return "No redundancy score", sc.get("reason") or "not enough endpoints answered"
    where = f"{sc['chain']}, the lowest of your chains; " if sc.get("chain") else ""
    return f"Redundancy score: {score_value(sc['value'])}", f"{where}{sc['heuristic']} heuristic; weights not yet validated"


def _other_scores(s: dict) -> list[str]:
    """One line per chain, when there is more than one."""
    return [f"{label}: {score_value(sc.get('value'))}" + (f" ({sc.get('reason')})" if sc.get("value") is None else "")
            for label, sc in (s.get("scores_by_chain") or {}).items() if isinstance(sc, dict)]


def iter_endpoint_rows(ep: dict, show_hosts: bool, repeat_labels: bool, code: bool = False):
    """Yield one list of cells per table row, for both the terminal and the Markdown table.

    repeat_labels=False blanks name, host and front door after an endpoint's first row
    (terminal style); True repeats them on every row (Markdown, so each row stands alone).
    code=True wraps node identities in backticks (Markdown).
    """
    host = [ep.get("host", "")] if show_hosts else []
    ep = {**ep, "name": f"{ep['name']} ({chain_label(ep)})"} if ep.get("evm") else ep
    if ep["status"] != "ok":
        yield [ep["name"], *host, _err_cell(ep), "-", "-", "-", _front_cell(ep)]
        return
    if ep.get("evm"):
        names = list(dict.fromkeys(str(v.get("client")).split("/")[0][:20] for v in ep.get("versions") or [] if isinstance(v, dict)))
        yield [ep["name"], *host, "not shown on EVM" + (f"; runs {', '.join(names[:3])}" if names else ""),
               f"{ep['samples']}/{ep.get('samples_attempted', ep['samples'])}", _latency_cell(ep["evm"]),
               "can't be seen", _front_cell(ep)]
        return
    for n, i in enumerate(ep["identities"]):
        lead = repeat_labels or n == 0
        ident = short(i["identity"], 12)
        yield [
            ep["name"] if lead else "",
            *(host if lead else [""] * len(host)),
            f"`{ident}`" if code else ident,
            f"{i['count']}/{ep['samples']}",
            _latency_cell(i),
            _backend_cell(i),
            _front_cell(ep) if lead else "",
        ]


def render_terminal(snapshot: dict, redactor: Redactor, console: Console | None = None, show_hosts: bool = False) -> None:
    console = console or Console()
    s = redactor.deep(shareable(snapshot, show_hosts))
    redactor.check(s)
    table = Table(title="FateMap", show_lines=False)
    table.add_column("Endpoint")
    if show_hosts:
        table.add_column("Host")
    table.add_column("Answered by (node identity)")
    table.add_column("Samples", justify="right")
    table.add_column("Median latency", justify="right")
    table.add_column("Node location (from gossip)")
    table.add_column("Front door (DNS)")
    for ep in s["endpoints"]:
        for row in iter_endpoint_rows(ep, show_hosts, repeat_labels=False):
            table.add_row(*(escape(c) for c in row))
    console.print(table)
    console.print()
    console.print("[bold]FINDINGS[/bold]")
    for f in _sorted_findings(s):
        console.print(f"  [{LEVEL_STYLE.get(f['level'], 'default')}]{escape('[' + f['level'] + ']')}[/] {escape(f['detail'])}", highlight=False)
    console.print()
    console.print("[bold]IN PLAIN ENGLISH[/bold]")
    for line in s.get("summary", []):
        console.print(f"  - {line}", highlight=False, markup=False)
    console.print()
    sc = s["score"]
    head, why = _score_line(sc)
    console.print(f"[bold]{escape(head)}[/bold]  ({escape(why)})", highlight=False)
    for dd in sc["deductions"]:
        console.print(f"  -{dd['points']:g}  {dd['reason']}", highlight=False, markup=False)
    for line in _other_scores(s):
        console.print(f"  {line}", highlight=False, markup=False)
    if (s.get("settings") or {}).get("geo", "off") == "off":
        console.print("City lookup was off, so shared-metro checks were skipped (use --geo to enable).", style="dim")
    rb = s.get("request_budget") or {}
    console.print(f"\nRequests sent: {rb.get('rpc_requests', 0)} JSON-RPC, {rb.get('ip_lookups', 0)} IP lookups "
                  f"(no URLs or keys).", style="dim", markup=False)


def render_markdown(snapshot: dict, redactor: Redactor, show_hosts: bool = False) -> str:
    s = redactor.deep(shareable(snapshot, show_hosts))

    def esc(value: Any) -> str:  # every value goes through this: a snapshot may come from someone else
        return md_escape(str(value))

    out = ["# FateMap report", ""]
    out.append(f"Probed {esc(s.get('started_at'))} from {esc(s.get('probe_location') or '') or 'one location (unlabelled)'}. "
               f"{esc(s['settings']['samples'])} identity samples per endpoint"
               + (f", up to {esc(s['settings']['cross_check'])} cross-check rounds." if s["settings"].get("cross_check") else "."))
    evm = any(ep.get("evm") for ep in s["endpoints"])
    solana = any(not ep.get("evm") for ep in s["endpoints"])
    if not solana:
        out[-1] = out[-1].replace(" identity samples", " samples")
    out.append("")
    sc = s["score"]
    title, why = _score_line(sc)
    out += [f"**{esc(title)}** ({esc(why)})", ""]
    for dd in sc["deductions"]:
        out.append(f"- −{dd['points']:g}: {esc(dd['reason'])}")
    if s.get("scores_by_chain"):
        out += ["", "Per chain:", "", *(f"- {esc(line)}" for line in _other_scores(s))]
    out += ["", "## In plain English", ""]
    out += [f"- {esc(line)}" for line in s.get("summary", [])]
    out += ["", "## Endpoints", ""]
    head = ["Endpoint"] + (["Host"] if show_hosts else []) + ["Node identity", "Samples", "Median latency", "Node location (gossip)", "Front door"]
    out.append("| " + " | ".join(head) + " |")
    out.append("|" + "---|" * len(head))
    for ep in s["endpoints"]:
        for row in iter_endpoint_rows(ep, show_hosts, repeat_labels=True, code=True):
            out.append("| " + " | ".join(esc(c).replace("|", "\\|") for c in row).replace("\n", " ") + " |")
    out += ["", "## Findings", ""]
    for f in _sorted_findings(s):
        out.append(f"- **[{esc(f['level'])}]** {esc(f['detail'])}")
    if s.get("failover"):
        out += ["", "## Failover exposure", "", f"Primary: {esc(s['failover']['primary'])}", ""]
        for b in s["failover"]["backups"]:
            b = map_strings(b, esc) | {"asn_via": {esc(n): esc(h) for n, h in (b.get("asn_via") or {}).items()}}
            if not b.get("checked", True):
                out.append(f"- {b['name']}: not checked, because it or the primary answered nothing ({b['status']}).")
                continue
            floor = "" if b.get("asn_complete", True) else "at least "
            hidden = "" if b.get("asn_complete", True) else "; part of the path is hidden"
            if b.get("nodes_unseen"):
                out.append(f"- {b['name']}: which nodes it uses can't be seen on this chain; at least {pct(b['asn_share'])} on a "
                           f"network the primary depends on ({b['status']})"
                           f"{'. Overlap: ' + ', '.join(f'{n} ({h})' for n, h in b['asn_via'].items()) if b.get('asn_via') else ''}.")
                continue
            out.append(f"- {b['name']}: {pct(b['node_share'])} of getIdentity samples on a node the primary uses"
                       f"{' (a lead only: the cross-check disputes it)' if b.get('node_doubted') else ''}; "
                       f"{floor}{pct(b['asn_share'])} on a network the primary depends on ({b['status']}{hidden})"
                       f"{'. Overlap: ' + ', '.join(f'{n} ({h})' for n, h in b['asn_via'].items()) if b.get('asn_via') else ''}.")
            if b.get("cross_node_share") is not None:
                out.append(f"- {b['name']}, asked in batches: {pct(b['cross_node_share'])} on a node the primary uses, "
                           f"at least {pct(b['cross_asn_share'])} on a network it depends on.")
    geo_off = (s.get("settings") or {}).get("geo", "off") == "off"
    out += ["", "## What this can't see", ""]
    if geo_off:
        out.append("- City-level overlap: geolocation was off for this run, so shared-metro checks were skipped.")
    if evm:
        out.append("- Which node answers an EVM endpoint, or where it is hosted: no EVM call says. Only front doors are compared there.")
    if solana:
        out.append(
            "- Which node serves every call you make. The cross-check tests batched getIdentity and minimumLedgerSlot; "
            "a provider can route sendTransaction, websockets or heavy reads somewhere else again.")
    out += [
            "- Nodes hidden from gossip, and origins behind CDNs.",
            "- Upstream carriers, power and buildings shared across different networks.",
            "- Other regions: results are from one vantage point.",
            "", "Labels: CONFIRMED = direct evidence; STRONG = solid indirect evidence; INFERRED = hint only; "
            "OPAQUE/UNKNOWN = could not see. A good score means no shared fate was found, not that none exists."]
    text = "\n".join(out) + "\n"
    redactor.assert_clean(text)
    return text


def render_html(snapshot: dict, redactor: Redactor, show_hosts: bool = False) -> str:
    md = render_markdown(snapshot, redactor, show_hosts)
    body = []
    in_table = False
    for line in md.splitlines():
        line = md_unescape(line)  # back to plain text; html.escape makes it safe here
        esc = html.escape(line)
        if line.startswith("|"):
            cells = [c.strip().replace("\\|", "|") for c in re.split(r"(?<!\\)\|", line.strip().removeprefix("|").removesuffix("|"))]
            if set(line.replace("|", "")) <= {"-"}:
                continue
            tag = "th" if not in_table else "td"
            if not in_table:
                body.append("<table>")
                in_table = True
            body.append("<tr>" + "".join(f"<{tag}>{_inline(html.escape(c))}</{tag}>" for c in cells) + "</tr>")
            continue
        if in_table:
            body.append("</table>")
            in_table = False
        if line.startswith("# "):
            body.append(f"<h1>{html.escape(line[2:])}</h1>")
        elif line.startswith("## "):
            body.append(f"<h2>{html.escape(line[3:])}</h2>")
        elif line.startswith("- "):
            body.append(f"<li>{_inline(html.escape(line[2:]))}</li>")
        elif line.strip():
            body.append(f"<p>{_inline(esc)}</p>")
    if in_table:
        body.append("</table>")
    page = (
        "<!DOCTYPE html><html><head><meta charset='utf-8'><title>FateMap report</title>"
        "<style>body{font-family:system-ui,sans-serif;max-width:1100px;margin:2rem auto;padding:0 1rem;color:#1d1d1f}"
        "table{border-collapse:collapse;width:100%;font-size:.9rem}td,th{border:1px solid #ddd;padding:.35rem .5rem;text-align:left}"
        "th{background:#f4f4f5}li{margin:.25rem 0}code{background:#f4f4f5;padding:0 .2rem}</style></head><body>"
        + "\n".join(body) + "</body></html>\n"
    )
    redactor.assert_clean(page)
    return page


def _inline(text: str) -> str:
    text = re.sub(r"\*\*(.+?)\*\*", r"<strong>\1</strong>", text)
    return re.sub(r"`(.+?)`", r"<code>\1</code>", text)


def render_json(snapshot: dict, redactor: Redactor, show_hosts: bool = False) -> str:
    return redactor.dumps(shareable(snapshot, show_hosts), indent=2) + "\n"
