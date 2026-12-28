"""fatemap command line. Exit codes live in exitcodes.ExitCode."""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import tempfile
import time
import traceback
from datetime import UTC, datetime
from pathlib import Path

from rich.console import Console
from rich.markup import escape

from . import __version__
from .attest import KEY_ENV, Signer, attest, key_secrets, key_text
from .config import Config, ConfigError, load_config, resolve_geo
from .exitcodes import ExitCode
from .graph import exit_code
from .probe import run_probe
from .redact import Redactor
from .report import render_html, render_json, render_markdown, render_terminal, score_value
from .snapshot import diff as snap_diff
from .snapshot import load as snap_load
from .snapshot import save as snap_save
from .snapshot import write_private


def _stdout_utf8() -> None:
    """Windows consoles and pipes default to cp1252, which can't encode the − and … in reports."""
    reconfigure = getattr(sys.stdout, "reconfigure", None)
    if reconfigure is not None:
        try:
            reconfigure(encoding="utf-8")
        except (ValueError, OSError):
            pass


def _parse_every(value: str) -> float:
    m = re.fullmatch(r"(\d+)([smhd])", value.strip())
    if not m:
        raise argparse.ArgumentTypeError("use a number plus s, m, h or d, e.g. 6h")
    if int(m.group(1)) < 1:
        raise argparse.ArgumentTypeError("must be at least 1s")
    return int(m.group(1)) * {"s": 1, "m": 60, "h": 3600, "d": 86400}[m.group(2)]


def _int_min(minimum: int):
    def parse(value: str) -> int:
        try:
            n = int(value)
        except ValueError:
            n = minimum - 1
        if n < minimum:
            raise argparse.ArgumentTypeError(f"must be a whole number, {minimum} or more")
        return n
    return parse


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="fatemap", description="Find which of your RPC providers would fail together (Solana and EVM chains).")
    p.add_argument("--version", action="version", version=f"fatemap {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    pr = sub.add_parser("probe", help="run all layers once")
    pr.add_argument("--config", required=True)
    pr.add_argument("--samples", type=_int_min(1))
    pr.add_argument("--interval-ms", type=_int_min(0))
    pr.add_argument("--json", dest="json_out", help="write the snapshot here (default: fatemap-snapshot-<time>.json)")
    pr.add_argument("--no-save", action="store_true", help="don't write a snapshot file")
    pr.add_argument("--show-hosts", action="store_true", help="show hostnames (private use only)")
    pr.add_argument("--geo", help="city lookup: off (default), ipapi (non-commercial, plain HTTP), or a local CSV path")
    pr.add_argument("--fail-on", choices=["confirmed_shared_node", "shared_asn", "any_inferred"])
    pr.add_argument("--quiet", action="store_true")

    rp = sub.add_parser("report", help="build a shareable report from a snapshot")
    rp.add_argument("--snapshot", default="latest",
                    help="snapshot file, or latest (the default): the newest fatemap-snapshot-*.json in this folder")
    rp.add_argument("--format", choices=["md", "html", "json"], default="md")
    rp.add_argument("--out")
    rp.add_argument("--show-hosts", action="store_true")
    rp.add_argument("--config", help="optional: config whose secrets should also be scrubbed")

    rp.add_argument("--sign", action="store_true",
                    help=f"with --format json: add key facts and an Ed25519 signature. The private key comes from {KEY_ENV}")

    df = sub.add_parser("diff", help="compare two snapshots")
    df.add_argument("old")
    df.add_argument("new")
    df.add_argument("--json", action="store_true")

    wt = sub.add_parser("watch", help="repeat probes and print drift to the terminal (alerts are not part of the free CLI)")
    wt.add_argument("--config", required=True)
    wt.add_argument("--every", type=_parse_every, default=_parse_every("6h"))
    wt.add_argument("--state-dir", default=".fatemap")
    wt.add_argument("--iterations", type=_int_min(0), default=0, help="stop after N runs (0 = forever)")
    return p


def _warnings(cfg: Config) -> list[str]:
    if cfg.defaults.redact:
        return cfg.warnings
    return [*cfg.warnings, "defaults.redact is false: keys can end up in snapshots and on screen, and the check that "
                           "refuses to write them is off."]


def _warn(warnings: list[str]) -> None:
    for w in warnings:
        Console(stderr=True).print(f"[bold red]warning:[/] {escape(w)}", highlight=False)


def _error_text(exc: Exception) -> str:
    """What went wrong, as console markup."""
    if isinstance(exc, ConfigError):
        return f"[red]config error:[/red] {escape(str(exc))}"
    # RuntimeError is what the redactor raises when a secret survives into output.
    if isinstance(exc, (OSError, ValueError, RuntimeError)):
        return f"[red]error:[/red] {escape(str(exc))}"
    where = traceback.extract_tb(exc.__traceback__)[-1]
    # Type and place only. The message could hold a key.
    return f"[red]internal error:[/red] {type(exc).__name__} at {Path(where.filename).name}:{where.lineno}"


def cmd_probe(args: argparse.Namespace, console: Console) -> int:
    cfg = load_config(args.config)
    _warn(_warnings(cfg))
    if args.samples is not None:
        cfg.defaults.samples = args.samples
    if args.interval_ms is not None:
        cfg.defaults.interval_ms = args.interval_ms
    if args.fail_on:
        cfg.policy.fail_on = args.fail_on
    if args.geo:
        cfg.defaults.geo = resolve_geo(args.geo, Path.cwd())
    red = Redactor(cfg.secrets, cfg.defaults.redact_headers, enabled=cfg.defaults.redact)
    progress = (lambda m: None) if args.quiet else (lambda m: console.print(f"[dim]… {escape(red.text(m))}[/dim]"))
    snap = run_probe(cfg, progress=progress)
    render_terminal(snap, red, console, show_hosts=args.show_hosts)
    if not args.no_save:
        out = args.json_out or f"fatemap-snapshot-{datetime.now(UTC).strftime('%Y%m%dT%H%M%SZ')}.json"
        snap_save(snap, out, red)
        console.print(f"Snapshot saved to {out}", style="dim")
        if not args.json_out:
            console.print("To make a shareable report from it: fatemap report --out report.md", style="dim")
    return exit_code(snap["endpoints"], snap["findings"], cfg.policy.fail_on)


def _latest_snapshot() -> Path:
    # The name holds a UTC timestamp, so the last name is the newest. File times change when files are copied.
    files = sorted(Path.cwd().glob("fatemap-snapshot-*.json"))
    if not files:
        raise ValueError("no fatemap-snapshot-*.json in this folder. Run fatemap probe first, or pass --snapshot FILE")
    return files[-1]


def cmd_report(args: argparse.Namespace, console: Console) -> int:
    if args.sign and args.format != "json":
        raise ValueError("--sign needs --format json")
    if args.sign and args.show_hosts:
        raise ValueError("--sign and --show-hosts don't go together: a signed report never holds hostnames")
    path = _latest_snapshot() if args.snapshot == "latest" else args.snapshot
    snap = snap_load(path)
    secrets: list[str] = []
    private_headers: list[str] = []
    if args.config:
        cfg = load_config(args.config)
        _warn(cfg.warnings)
        secrets, private_headers = cfg.secrets, cfg.defaults.redact_headers
    signer = None
    if args.sign:
        signer = Signer.from_text(key_text())
        secrets = [*secrets, *key_secrets(key_text())]
    red = Redactor(secrets, private_headers)
    snap = red.hide_header_clues(snap)
    if signer:
        text = json.dumps(attest(snap, red, signer), indent=2) + "\n"
        # stderr, so stdout stays pure JSON
        Console(stderr=True).print(f"Signed. Public key: {signer.public_key}", style="dim", highlight=False, soft_wrap=True)
    else:
        text = {"md": render_markdown, "html": render_html, "json": render_json}[args.format](snap, red, args.show_hosts)
    if args.out:
        if args.show_hosts:
            write_private(args.out, text)
        else:  # made to be shared
            Path(args.out).write_text(text, encoding="utf-8")
        console.print(f"Report on {Path(path).name} written to {args.out}", style="dim")
    else:
        _stdout_utf8()
        sys.stdout.write(text)
    return ExitCode.CLEAN


def _print_drift(d: dict, console: Console) -> None:
    """Changes first, then what was different but could be plain sampling luck."""
    for c in d["changes"]:
        console.print(f"  ~ {c}", highlight=False, markup=False)
    for sign, key in (("+", "new_findings"), ("-", "resolved_findings")):
        for f in d[key]:
            console.print(f"  {sign} [{f['level']}] {f['detail']}", highlight=False, markup=False)
    if d["notes"]:
        console.print("Not counted as drift (sampling luck could explain it):")
    for note in d["notes"]:
        console.print(f"  ? {note}", highlight=False, markup=False)


def cmd_diff(args: argparse.Namespace, console: Console) -> int:
    d = snap_diff(snap_load(args.old), snap_load(args.new))
    if args.json:
        _stdout_utf8()
        sys.stdout.write(json.dumps(d, indent=2, default=str) + "\n")
    else:
        if not d["drift"]:
            console.print("No drift.")
        _print_drift(d, console)
        console.print(f"Score: {score_value(d['score']['old'])} -> {score_value(d['score']['new'])}")
    return ExitCode.SHARED if d["drift"] else ExitCode.CLEAN


def _load_last(last: Path, console: Console) -> dict | None:
    """The previous run, or None. A damaged file is set aside: left in place it would fail every later run."""
    if not last.exists():
        return None
    try:
        return snap_load(last)
    except ValueError as exc:
        bad = last.with_suffix(".bad")
        last.replace(bad)
        console.print(f"[red]error:[/red] {escape(str(exc))}. Moved it to {escape(bad.name)}; starting over from this run.")
        return None


def cmd_watch(args: argparse.Namespace, console: Console) -> int:
    state = Path(args.state_dir)
    state.mkdir(parents=True, exist_ok=True)
    last = state / "last.json"
    runs = 0
    drifted = False
    failed = True  # until a run completes
    warned: list[str] = []

    def result() -> ExitCode:
        return ExitCode.FAILED if failed else ExitCode.SHARED if drifted else ExitCode.CLEAN

    try:
        cfg = load_config(args.config)  # a wrong path or a broken config stops us here, not on every run
        while True:
            try:
                if runs:
                    cfg = load_config(args.config)  # picks up edits
                if _warnings(cfg) != warned:
                    warned = _warnings(cfg)
                    _warn(warned)
                failed, drift = _watch_once(cfg, last, console)
                drifted = drifted or drift
            except Exception as exc:  # one bad run must not end a monitor
                failed = True
                stamp = datetime.now(UTC).isoformat(timespec="seconds")
                console.print(f"{stamp} this run failed. {_error_text(exc)}")
            runs += 1
            if args.iterations and runs >= args.iterations:
                return result()
            time.sleep(args.every)
    except KeyboardInterrupt:  # the normal way to stop
        console.print("Stopped.")
        return result()


def _watch_once(cfg: Config, last: Path, console: Console) -> tuple[bool, bool]:
    """One probe, compared with the last. Returns (failed, drifted)."""
    red = Redactor(cfg.secrets, cfg.defaults.redact_headers, enabled=cfg.defaults.redact)
    # Compare what gets saved, so masking alone never looks like drift.
    snap = json.loads(red.dumps(run_probe(cfg)))
    failed = all(e["status"] != "ok" for e in snap["endpoints"])
    drifted = False
    had_last = last.exists()
    old = _load_last(last, console)
    if old:
        d = snap_diff(old, snap)
        stamp = datetime.now(UTC).isoformat(timespec="seconds")
        drifted = d["drift"]
        if drifted:
            console.print(f"[bold yellow]{stamp} drift detected[/]")
        else:
            console.print(f"{stamp} no drift (score {score_value(snap['score']['value'])})")
        _print_drift(d, console)
    # Written aside, then swapped in, so stopping mid-write can't leave half a file. The name is
    # unique, so two watches sharing a folder can't write into each other's file.
    fd, tmp = tempfile.mkstemp(prefix="last-", suffix=".tmp", dir=last.parent)
    os.close(fd)
    try:
        snap_save(snap, tmp, red)
        Path(tmp).replace(last)
    finally:
        Path(tmp).unlink(missing_ok=True)
    return failed or (had_last and not old), drifted


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    _stdout_utf8()
    console = Console()
    try:
        return {"probe": cmd_probe, "report": cmd_report, "diff": cmd_diff, "watch": cmd_watch}[args.cmd](args, console)
    except KeyboardInterrupt:
        return ExitCode.FAILED
    except Exception as exc:  # uncaught, Python would exit 1, which CI reads as "shared fate found"
        console.print(_error_text(exc))
        return ExitCode.FAILED


if __name__ == "__main__":
    sys.exit(main())
