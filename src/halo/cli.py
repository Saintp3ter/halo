"""Halo command-line interface."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Optional

import typer
from rich.console import Console
from rich.table import Table

from . import __version__, data, report
from .logparse import parse_log
from .lookup import Enricher, IPInfo

app = typer.Typer(add_completion=False, no_args_is_help=True,
                  help="Halo by Saint: offline IP intelligence and log triage.")
console = Console()


def version_cb(value: bool):
    if value:
        console.print(f"halo {__version__}")
        raise typer.Exit()


@app.callback()
def root(version: bool = typer.Option(False, "--version", callback=version_cb, is_eager=True, help="Show version and exit.")):
    pass


def get_enricher(rdns: bool) -> Enricher:
    enr = Enricher(rdns=rdns)
    if not enr.ready:
        console.print("[red]No geolocation database found.[/] Run [bold]halo update[/] first "
                      f"(data folder: {data.DATA_DIR}).")
        raise typer.Exit(1)
    if not enr.lists:
        console.print("[yellow]No blocklists loaded; run halo update to get them.[/]")
    return enr


def flags(info: IPInfo) -> str:
    tags = [f"[red]{l}[/]" for l in info.lists]
    if info.hosting:
        tags.append("[yellow]hosting[/]")
    return ", ".join(tags) or "-"


def render(results: list[IPInfo], hits: dict | None = None, failures: dict | None = None) -> None:
    table = Table(title=f"Halo v{__version__}", header_style="bold magenta")
    if hits is not None:
        table.add_column("Hits", justify="right")
        table.add_column("Failed", justify="right")
    for col in ("IP", "Location", "Network", "Reverse DNS", "Flags"):
        table.add_column(col, overflow="fold")
    for r in results:
        counts = []
        if hits is not None:
            f = failures.get(r.ip, 0)
            counts = [str(hits.get(r.ip, 0)), f"[red]{f}[/]" if f else "0"]
        if r.status != "ok":
            table.add_row(*counts, r.ip, f"[dim]{r.status}: {r.note}[/]", "", "", "")
            continue
        loc = ", ".join(p for p in (r.city, r.region, r.country) if p)
        table.add_row(*counts, r.ip, loc or "-", f"{r.asn}\n[dim]{r.org}[/]", r.rdns or "-", flags(r))
    console.print(table)
    console.print("[dim]Geolocation is approximate. IP data by DB-IP (db-ip.com) or MaxMind GeoLite2.[/]")


def write_html(path: Path, html_text: str) -> None:
    path.write_text(html_text, encoding="utf-8")
    console.print(f"[green]Report written:[/] {path.resolve()}")


@app.command()
def ip(
    ips: Optional[list[str]] = typer.Argument(None, help="One or more IP addresses."),
    file: Optional[Path] = typer.Option(None, "--file", "-f", help="File with one IP per line."),
    as_json: bool = typer.Option(False, "--json", help="Print JSON instead of a table."),
    html_out: Optional[Path] = typer.Option(None, "--html", help="Also write an HTML report to this file."),
    no_rdns: bool = typer.Option(False, "--no-rdns", help="Skip reverse DNS (no network traffic at all)."),
) -> None:
    """Look up location, network owner, reverse DNS and blocklist hits for IPs."""
    targets = list(ips or [])
    if file:
        targets += [l.strip() for l in file.read_text().splitlines() if l.strip() and not l.startswith("#")]
    if not targets:
        console.print("[red]Give at least one IP, or use --file.[/]")
        raise typer.Exit(1)
    enr = get_enricher(not no_rdns)
    results = enr.lookup(targets)
    enr.close()
    if as_json:
        print(json.dumps([r.to_dict() for r in results], indent=2))
    else:
        render(results)
    if html_out:
        write_html(html_out, report.build(results, source="IP lookup"))


@app.command()
def logs(
    log: Path = typer.Argument(..., help="Log file (auth.log, access.log, firewall export...)."),
    top: int = typer.Option(25, "--top", "-t", help="Show the N most active IPs (0 = all)."),
    sort: str = typer.Option("failed", "--sort", help="Sort by 'failed' or 'hits'."),
    include_private: bool = typer.Option(False, "--include-private", help="Keep private/internal IPs."),
    as_json: bool = typer.Option(False, "--json", help="Print JSON instead of a table."),
    html_out: Optional[Path] = typer.Option(None, "--html", help="Also write an HTML report to this file."),
    no_rdns: bool = typer.Option(False, "--no-rdns", help="Skip reverse DNS (no network traffic at all)."),
) -> None:
    """Pull every IP out of a log, count hits and failed logins, and enrich the worst."""
    if not log.is_file():
        console.print(f"[red]Log file not found: {log}[/]")
        raise typer.Exit(1)
    if sort not in ("failed", "hits"):
        console.print("[red]--sort must be 'failed' or 'hits'.[/]")
        raise typer.Exit(1)
    stats = parse_log(log, include_private=include_private)
    if not stats.hits:
        console.print(f"[yellow]No public IPs found in {stats.lines} lines.[/]")
        raise typer.Exit()
    ranked = sorted(stats.hits, reverse=True, key=lambda i: (stats.failures[i], stats.hits[i])
                    if sort == "failed" else (stats.hits[i], stats.failures[i]))
    chosen = ranked[:top] if top > 0 else ranked
    enr = get_enricher(not no_rdns)
    if not as_json:
        console.print(f"Scanned [bold]{stats.lines}[/] lines: [bold]{len(stats.hits)}[/] unique IPs, "
                      f"[bold red]{sum(stats.failures.values())}[/] failed-login events. "
                      f"Showing {'all' if len(chosen) == len(ranked) else f'top {len(chosen)}'}.")
    results = enr.lookup(chosen)
    enr.close()
    if as_json:
        print(json.dumps([dict(r.to_dict(), hits=stats.hits[r.ip], failed=stats.failures[r.ip]) for r in results], indent=2))
    else:
        render(results, stats.hits, stats.failures)
    if html_out:
        write_html(html_out, report.build(results, source=log.name, hits=stats.hits,
                                          failures=stats.failures, lines=stats.lines))


@app.command()
def update(force: bool = typer.Option(False, "--force", help="Re-download databases even if current.")) -> None:
    """Download the free offline databases and blocklists into the data folder."""
    console.print(f"Updating data in [bold]{data.DATA_DIR}[/] ...")
    ok = data.update(log=console.print, force=force)
    if not ok:
        raise typer.Exit(1)


@app.command()
def status() -> None:
    """Show which databases and blocklists are installed."""
    import datetime as dt
    console.print(f"Data folder: [bold]{data.DATA_DIR}[/]")
    for title, p in (("City/geo DB", data.city_db()), ("ASN DB", data.asn_db())):
        if p:
            age = dt.datetime.now() - dt.datetime.fromtimestamp(p.stat().st_mtime)
            console.print(f"  {title}: [green]{p.name}[/] ({age.days} days old)")
        else:
            console.print(f"  {title}: [red]missing[/]")
    for name, netset in data.load_lists().items():
        console.print(f"  {data.label(name)}: [green]{netset.size}[/] entries")


if __name__ == "__main__":
    app()
