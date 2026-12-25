"""``mcp-rbac-gateway`` command-line interface."""

from __future__ import annotations

import asyncio
import json
import logging
import os
import re
import sys
import time
from datetime import datetime
from pathlib import Path
from typing import Annotated, Any

import typer
from rich import box
from rich.console import Console, Group
from rich.logging import RichHandler
from rich.markup import escape
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from . import __version__
from .audit import AuditLog, AuditSummary
from .config import SentinelConfig, load_config
from .models import AuditDecision

app = typer.Typer(
    name="mcp-rbac-gateway",
    help="Security, RBAC and audit gateway for MCP servers and AI agents.",
    no_args_is_help=True,
    add_completion=False,
    rich_markup_mode="rich",
)
# stdout belongs to the MCP protocol in `wrap`; everything human-facing goes to stderr.
err = Console(stderr=True)
out = Console()

ConfigOpt = Annotated[
    Path,
    typer.Option("--config", "-c", help="Path to sentinel.yaml.", envvar="SENTINEL_CONFIG"),
]


def _setup_logging(verbose: bool) -> None:
    logging.basicConfig(
        level=logging.DEBUG if verbose else logging.INFO,
        format="%(message)s",
        handlers=[RichHandler(console=err, show_path=False, rich_tracebacks=True)],
        force=True,
    )


def _load(config: Path) -> SentinelConfig:
    if not config.exists():
        err.print(f"[red]config file not found:[/] {config}")
        raise typer.Exit(2)
    try:
        return load_config(config)
    except Exception as exc:
        err.print(Panel(str(exc), title=f"invalid config: {config}", border_style="red"))
        raise typer.Exit(2) from exc


def _version_cb(value: bool) -> None:
    if value:
        out.print(f"mcp-rbac-gateway {__version__}")
        raise typer.Exit()


@app.callback()
def _root(
    version: Annotated[
        bool, typer.Option("--version", callback=_version_cb, is_eager=True, help="Show version.")
    ] = False,
) -> None:
    pass


# --------------------------------------------------------------------- wrap


@app.command(context_settings={"allow_extra_args": True, "ignore_unknown_options": True})
def wrap(
    ctx: typer.Context,
    config: ConfigOpt = Path("sentinel.yaml"),
    agent: Annotated[
        str | None, typer.Option("--agent", "-a", help="Agent identity for this session.")
    ] = None,
    approval_port: Annotated[
        int | None,
        typer.Option(help="Also serve the approval API on this port (webhook HITL mode)."),
    ] = None,
    open_approvals: Annotated[
        bool,
        typer.Option(
            "--allow-unauthenticated-approvals",
            help="Serve /approvals without a token (hitl.webhook.token_env unset). "
            "Anyone who can reach the port can approve.",
        ),
    ] = False,
    verbose: Annotated[bool, typer.Option("--verbose", "-v")] = False,
) -> None:
    """Run a stdio MCP server behind the gateway.

    The upstream command comes from [bold]upstream.command[/] in the config,
    or from everything after [bold]--[/]:

        mcp-rbac-gateway wrap -c sentinel.yaml --agent researcher -- python -m my_server
    """
    _setup_logging(verbose)
    cfg = _load(config)
    command = list(ctx.args) or cfg.upstream.command
    if not command:
        err.print("[red]no upstream command:[/] set upstream.command or pass it after --")
        raise typer.Exit(2)

    from .gateway import Sentinel
    from .proxy import StdioProxy

    if approval_port and not _approval_token(cfg) and not open_approvals:
        err.print(
            "[red]approval API has no auth:[/] set hitl.webhook.token_env (and that variable), "
            "or pass --allow-unauthenticated-approvals"
        )
        raise typer.Exit(2)
    sentinel = Sentinel(cfg)
    proxy = StdioProxy(
        sentinel, command, agent_id=agent, env=cfg.upstream.env, cwd=cfg.upstream.cwd
    )
    logging.getLogger("mcp_rbac_gateway").info(
        "mcp-rbac-gateway guarding [bold]%s[/] as agent [bold]%s[/]",
        " ".join(command),
        sentinel.agent_or_default(agent),
        extra={"markup": True},
    )

    async def main() -> int:
        server_task = None
        if approval_port:
            server_task = asyncio.create_task(
                _serve_approvals(sentinel, cfg, approval_port, open_approvals)
            )
        try:
            return await proxy.run()
        finally:
            if server_task:
                server_task.cancel()

    try:
        code = asyncio.run(main())
    except KeyboardInterrupt:
        code = 130
    finally:
        sentinel.close()
    raise typer.Exit(code)


def _approval_token(cfg: SentinelConfig) -> str | None:
    token_env = cfg.hitl.webhook.token_env
    return os.environ.get(token_env) if token_env else None


async def _serve_approvals(
    sentinel: Any, cfg: SentinelConfig, port: int, allow_unauthenticated: bool = False
) -> None:
    import uvicorn
    from fastapi import FastAPI

    from .hitl import create_approval_router

    api = FastAPI(title="mcp-rbac-gateway approvals")
    api.include_router(
        create_approval_router(
            sentinel.broker,
            _approval_token(cfg),
            allow_unauthenticated=allow_unauthenticated,
        )
    )
    server = uvicorn.Server(uvicorn.Config(api, host="127.0.0.1", port=port, log_level="warning"))
    await server.serve()


def _build_or_exit(proxy: Any, sentinel: Any) -> Any:
    try:
        return proxy.build_app()
    except ValueError as exc:
        sentinel.close()
        err.print(f"[red]{escape(str(exc))}[/]")
        err.print("set hitl.webhook.token_env, or pass --allow-unauthenticated-approvals")
        raise typer.Exit(2) from exc


def _has_approvals(app_: Any) -> bool:
    return any(getattr(r, "path", "").startswith("/approvals") for r in app_.routes)


# -------------------------------------------------------------------- serve


@app.command()
def serve(
    config: ConfigOpt = Path("sentinel.yaml"),
    upstream_url: Annotated[
        str | None, typer.Option(help="Upstream MCP endpoint (defaults to upstream.url).")
    ] = None,
    host: str = "127.0.0.1",
    port: int = 8765,
    path: Annotated[str, typer.Option(help="Path for the Streamable HTTP endpoint.")] = "/mcp",
    agent: Annotated[
        str | None, typer.Option("--agent", "-a", help="Agent used when no header is sent.")
    ] = None,
    open_approvals: Annotated[
        bool,
        typer.Option(
            "--allow-unauthenticated-approvals",
            help="Serve /approvals without a token (hitl.webhook.token_env unset). "
            "Anyone who can reach the port can approve.",
        ),
    ] = False,
    verbose: Annotated[bool, typer.Option("--verbose", "-v")] = False,
) -> None:
    """Run an HTTP (Streamable HTTP + legacy SSE) reverse proxy in front of an MCP server."""
    _setup_logging(verbose)
    cfg = _load(config)
    url = upstream_url or cfg.upstream.url
    if not url:
        err.print("[red]no upstream URL:[/] set upstream.url or pass --upstream-url")
        raise typer.Exit(2)
    import uvicorn

    from .gateway import Sentinel
    from .proxy import HttpProxy

    sentinel = Sentinel(cfg)
    proxy = HttpProxy(
        sentinel,
        url,
        path=path,
        default_agent=agent,
        headers=cfg.upstream.headers,
        approval_token=_approval_token(cfg),
        allow_unauthenticated_approvals=open_approvals,
    )
    app_ = _build_or_exit(proxy, sentinel)
    err.print(
        Panel.fit(
            f"[bold]mcp-rbac-gateway[/] {__version__}\n"
            f"proxy    http://{host}:{port}{path}  (legacy SSE: /sse)\n"
            f"upstream {url}"
            + (f"\napprovals http://{host}:{port}/approvals" if _has_approvals(app_) else ""),
            border_style="cyan",
        )
    )
    try:
        uvicorn.run(app_, host=host, port=port, log_level="warning")
    finally:
        sentinel.close()


@app.command("proxy-http")
def proxy_http(
    config: ConfigOpt = Path("sentinel.yaml"),
    upstream_url: Annotated[
        str | None, typer.Option(help="Upstream MCP endpoint (defaults to upstream.url).")
    ] = None,
    host: str = "127.0.0.1",
    port: int = 8765,
    path: Annotated[str, typer.Option(help="Path for the MCP endpoint.")] = "/mcp",
    agent: Annotated[
        str | None, typer.Option("--agent", "-a", help="Agent used when no header is sent.")
    ] = None,
    open_approvals: Annotated[
        bool,
        typer.Option(
            "--allow-unauthenticated-approvals",
            help="Serve /approvals without a token (hitl.webhook.token_env unset). "
            "Anyone who can reach the port can approve.",
        ),
    ] = False,
    dual_era: Annotated[
        bool,
        typer.Option("--dual-era", help="Also serve 2025-era clients on the same endpoint."),
    ] = False,
    verbose: Annotated[bool, typer.Option("--verbose", "-v")] = False,
) -> None:
    """Run a stateless Streamable HTTP proxy (MCP 2026-07-28: no initialize, no sessions).

    With [bold]--dual-era[/], 2025-era clients (initialize, sessions, SSE) are
    served on the same endpoint, dispatched on the MCP-Protocol-Version header.
    """
    _setup_logging(verbose)
    cfg = _load(config)
    url = upstream_url or cfg.upstream.url
    if not url:
        err.print("[red]no upstream URL:[/] set upstream.url or pass --upstream-url")
        raise typer.Exit(2)
    import uvicorn

    from .gateway import Sentinel
    from .mcp import SUPPORTED_STATELESS_VERSIONS
    from .proxy import DualHttpProxy, StatelessHttpProxy

    sentinel = Sentinel(cfg)
    cls = DualHttpProxy if dual_era else StatelessHttpProxy
    proxy = cls(
        sentinel,
        url,
        path=path,
        default_agent=agent,
        headers=cfg.upstream.headers,
        approval_token=_approval_token(cfg),
        allow_unauthenticated_approvals=open_approvals,
    )
    app_ = _build_or_exit(proxy, sentinel)
    err.print(
        Panel.fit(
            f"[bold]mcp-rbac-gateway[/] {__version__} ({'dual-era' if dual_era else 'stateless'})\n"
            f"proxy    http://{host}:{port}{path}  "
            f"(MCP {', '.join(SUPPORTED_STATELESS_VERSIONS)})\n"
            f"upstream {url}"
            + (f"\napprovals http://{host}:{port}/approvals" if _has_approvals(app_) else ""),
            border_style="cyan",
        )
    )
    try:
        uvicorn.run(app_, host=host, port=port, log_level="warning")
    finally:
        sentinel.close()


# ------------------------------------------------------------------- report

_SINCE_RE = re.compile(r"^(\d+(?:\.\d+)?)\s*([smhdw])$")
_UNITS = {"s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}

_DECISION_STYLE = {
    AuditDecision.ALLOWED.value: "green",
    AuditDecision.APPROVED.value: "cyan",
    AuditDecision.BLOCKED_POLICY.value: "red",
    AuditDecision.BLOCKED_INJECTION.value: "magenta",
    AuditDecision.DENIED_BY_HUMAN.value: "yellow",
    AuditDecision.APPROVAL_TIMEOUT.value: "yellow",
    AuditDecision.ERROR.value: "bright_red",
    AuditDecision.PENDING_APPROVAL.value: "blue",
    AuditDecision.SHADOW_BLOCKED.value: "bold yellow",
    AuditDecision.BLOCKED_RATE_LIMIT.value: "yellow",
    AuditDecision.BLOCKED_LOOP.value: "bright_magenta",
    AuditDecision.BLOCKED_AUDIT.value: "bright_red",
    AuditDecision.STARTED.value: "blue",
}


def parse_since(value: str | None) -> float | None:
    """``"24h"`` -> unix timestamp 24 hours ago. ``None``/``"all"`` -> no limit."""
    if value is None or value == "all":
        return None
    match = _SINCE_RE.match(value.strip().lower())
    if not match:
        raise typer.BadParameter("use a duration like 30m, 24h, 7d or 'all'")
    return time.time() - float(match.group(1)) * _UNITS[match.group(2)]


def _fmt_ms(value: float | None) -> str:
    if value is None:
        return "-"
    return f"{value:,.1f} ms" if value < 10_000 else f"{value / 1000:,.1f} s"


def _bar(part: int, total: int, width: int = 20) -> str:
    if total == 0:
        return ""
    filled = round(width * part / total)
    return "█" * filled + "░" * (width - filled)


def render_report(log: AuditLog, *, since: float | None, agent: str | None, limit: int) -> Group:
    summary: AuditSummary = log.summary(since=since, agent_id=agent)
    blocked = sum(n for d, n in summary.by_decision.items() if AuditDecision(d).is_block)
    allowed = summary.by_decision.get("allowed", 0) + summary.by_decision.get("approved", 0)

    def stamp(ts: float | None) -> str:
        return datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S") if ts else "-"

    header = Table.grid(padding=(0, 3))
    for _ in range(5):
        header.add_column(justify="center")
    header.add_row(
        Text(f"{summary.total:,}", style="bold"),
        Text(f"{allowed:,}", style="bold green"),
        Text(f"{blocked:,}", style="bold red"),
        Text(f"{summary.redactions:,}", style="bold yellow"),
        Text(f"{summary.injections:,}", style="bold magenta"),
    )
    header.add_row("calls", "allowed", "blocked", "redactions", "injection hits")
    window = f"{stamp(summary.first_ts)} → {stamp(summary.last_ts)}"
    overview = Panel(
        header, title="[bold]mcp-rbac-gateway report[/]", subtitle=window, border_style="cyan"
    )

    decisions = Table(title="Decisions", box=box.SIMPLE_HEAVY, expand=True)
    decisions.add_column("decision")
    decisions.add_column("count", justify="right")
    decisions.add_column("share")
    for name, count in sorted(summary.by_decision.items(), key=lambda kv: -kv[1]):
        style = _DECISION_STYLE.get(name, "white")
        decisions.add_row(
            Text(name, style=style), f"{count:,}", Text(_bar(count, summary.total), style=style)
        )

    agents = Table(title="Agents", box=box.SIMPLE_HEAVY, expand=True)
    for col, justify in (
        ("agent", "left"),
        ("calls", "right"),
        ("blocked", "right"),
        ("approved", "right"),
        ("block rate", "right"),
    ):
        agents.add_column(col, justify=justify)  # type: ignore[arg-type]
    for a in summary.agents:
        rate = a.blocked / a.calls if a.calls else 0
        agents.add_row(
            Text(a.agent_id),
            f"{a.calls:,}",
            f"{a.blocked:,}",
            f"{a.approvals:,}",
            Text(f"{rate:.0%}", style="red" if rate >= 0.25 else "green"),
        )

    tools = Table(title="Tools", box=box.SIMPLE_HEAVY, expand=True)
    for col, justify in (
        ("tool", "left"),
        ("calls", "right"),
        ("blocked", "right"),
        ("avg latency", "right"),
        ("p95 latency", "right"),
    ):
        tools.add_column(col, justify=justify)  # type: ignore[arg-type]
    for t in summary.tools:
        tools.add_row(
            Text(t.tool),
            f"{t.calls:,}",
            f"{t.blocked:,}",
            _fmt_ms(t.avg_latency_ms),
            _fmt_ms(t.p95_latency_ms),
        )

    recent = Table(title=f"Last {limit} events", box=box.SIMPLE, expand=True)
    for col in ("time", "agent", "tool", "decision", "latency", "reason"):
        recent.add_column(col, overflow="fold")
    for e in log.query(since=since, agent_id=agent, limit=limit):
        recent.add_row(
            datetime.fromtimestamp(e.ts).strftime("%H:%M:%S"),
            Text(e.agent_id),
            Text(e.tool),
            Text(e.decision.value, style=_DECISION_STYLE.get(e.decision.value, "white")),
            _fmt_ms(e.latency_ms),
            Text(e.reason[:160]),
        )

    parts: list[Any] = [overview]
    shadow = _shadow_panel(summary, limit)
    if shadow is not None:
        parts.append(shadow)
    parts += [decisions, agents, tools, recent]
    return Group(*parts)


def _shadow_panel(summary: AuditSummary, limit: int) -> Panel | None:
    """Would-be blocks from ``enforcement_mode: shadow``, kept apart from real blocks."""
    if not summary.shadow_blocked:
        return None
    table = Table(box=box.SIMPLE, expand=True)
    for col, justify in (
        ("count", "right"),
        ("agent", "left"),
        ("tool", "left"),
        ("would be", "left"),
        ("reason (rule)", "left"),
    ):
        table.add_column(col, justify=justify, overflow="fold")  # type: ignore[arg-type]
    for row in summary.shadow[:limit]:
        table.add_row(
            f"{row.count:,}",
            Text(row.agent_id),
            Text(row.tool),
            Text(row.would_be or "-", style=_DECISION_STYLE.get(row.would_be, "white")),
            Text(row.reason[:200]),
        )
    more = len(summary.shadow) - limit
    if more > 0:
        table.caption = f"+{more} more groups"
    note = Text(
        f"{summary.shadow_blocked:,} call(s) would have been blocked in enforce mode but ran, "
        "because enforcement_mode is shadow. They are not counted as blocked above.",
        style="yellow",
    )
    return Panel(
        Group(note, table),
        title="[bold yellow]⚠ Shadow mode: would-be blocks[/]",
        border_style="yellow",
    )


@app.command()
def report(
    db: Annotated[
        Path | None, typer.Option(help="Audit database (defaults to audit.path in config).")
    ] = None,
    config: Annotated[
        Path | None,
        typer.Option("--config", "-c", help="sentinel.yaml to read audit.path from."),
    ] = None,
    since: Annotated[str, typer.Option(help="Time window: 30m, 24h, 7d or 'all'.")] = "24h",
    agent: Annotated[str | None, typer.Option("--agent", "-a")] = None,
    limit: Annotated[int, typer.Option(help="Number of recent events to show.")] = 15,
    as_json: Annotated[bool, typer.Option("--json", help="Print the summary as JSON.")] = False,
    watch: Annotated[
        float | None, typer.Option(help="Refresh every N seconds (live dashboard).")
    ] = None,
) -> None:
    """Show a dashboard of tool calls, blocks, approvals and latency from the audit trail."""
    path = db
    if path is None:
        cfg_path = config or Path("sentinel.yaml")
        path = Path(_load(cfg_path).audit.path) if cfg_path.exists() else Path(".sentinel/audit.db")
    if not path.exists():
        err.print(f"[yellow]no audit database at {path} yet[/] - run some tool calls first.")
        raise typer.Exit(1)
    window = parse_since(since)
    with AuditLog(path) as log:
        if as_json:
            payload: dict[str, Any] = log.summary(since=window, agent_id=agent).model_dump()
            payload["recent"] = [
                e.model_dump(mode="json")
                for e in log.query(since=window, agent_id=agent, limit=limit)
            ]
            sys.stdout.write(json.dumps(payload, indent=2) + "\n")
            return
        if watch:
            from rich.live import Live

            with Live(console=out, refresh_per_second=4, screen=False) as live:
                try:
                    while True:
                        live.update(
                            render_report(log, since=parse_since(since), agent=agent, limit=limit)
                        )
                        time.sleep(watch)
                except KeyboardInterrupt:
                    return
        out.print(render_report(log, since=window, agent=agent, limit=limit))


# ------------------------------------------------------------- verify-audit


@app.command("verify-audit")
def verify_audit(
    db: Annotated[
        Path | None, typer.Option(help="Audit database (defaults to audit.path in config).")
    ] = None,
    config: Annotated[
        Path | None,
        typer.Option(
            "--config", "-c", help="sentinel.yaml to read audit.path and signing_key_env from."
        ),
    ] = None,
    key_env: Annotated[
        str | None,
        typer.Option(help="Environment variable holding the HMAC key (overrides the config)."),
    ] = None,
    as_json: Annotated[bool, typer.Option("--json", help="Print the result as JSON.")] = False,
) -> None:
    """Verify the audit hash chain (audit.tamper_evident).

    Exits 0 when every chained row verifies, 1 when a row was modified or deleted
    (the first bad row id is printed), 2 when the database is missing, the key is
    not set, or no row is chained.
    """
    path = db
    env_name = key_env
    cfg_path = config or Path("sentinel.yaml")
    if cfg_path.exists() and (path is None or env_name is None):
        audit_cfg = _load(cfg_path).audit
        path = path or Path(audit_cfg.path)
        env_name = env_name or audit_cfg.signing_key_env
    elif config is not None:
        _load(config)  # prints "config file not found" and exits 2
    path = path or Path(".sentinel/audit.db")
    if not path.exists():
        err.print(f"[red]no audit database at {path}[/]")
        raise typer.Exit(2)
    key: str | None = None
    if env_name:
        key = os.environ.get(env_name)
        if not key:
            err.print(f"[red]signing key variable {env_name} is not set[/]")
            raise typer.Exit(2)
    with AuditLog(path) as log:
        result = log.verify_chain(key=key)
    if as_json:
        sys.stdout.write(result.model_dump_json(indent=2) + "\n")
    elif result.ok and result.verified_rows:
        before = result.unchained_rows
        note = f", {before:,} written before the chain started" if before else ""
        out.print(
            f"[green]audit chain OK[/]: {result.verified_rows:,} row(s) verified{note}"
            f"\nhead: id {result.head_id} {result.head_hash}",
            soft_wrap=True,
        )
    elif result.ok:
        err.print(
            f"[yellow]nothing to verify[/]: {result.total_rows:,} row(s), none chained "
            "(set audit.tamper_evident: true)"
        )
    else:
        out.print(
            f"[red]audit chain BROKEN[/] at row id [bold]{result.first_bad_id}[/] "
            f"({len(result.breaks)} problem(s) shown)"
        )
        for b in result.breaks:
            out.print(f"  id {b.id}: {escape(b.reason)}")
    if not result.ok:
        raise typer.Exit(1)
    if not result.verified_rows:
        raise typer.Exit(2)


# --------------------------------------------------------------------- pins


@app.command()
def pins(
    config: ConfigOpt = Path("sentinel.yaml"),
    accept: Annotated[
        list[str] | None,
        typer.Option("--accept", help="Pin the latest definition of this tool (repeatable)."),
    ] = None,
    accept_all: Annotated[
        bool, typer.Option("--accept-all", help="Pin the latest definition of every tool.")
    ] = False,
    as_json: Annotated[bool, typer.Option("--json", help="Print the pins as JSON.")] = False,
) -> None:
    """Show the pinned tool definitions (tools.pins_path) and accept changed ones.

    A running gateway picks up an accepted definition at once. Exits 1 while a
    definition differs from its pin.
    """
    path = _load(config).tools.pins_path
    if path is None:
        err.print("[red]tools.pins_path is not set:[/] pins are in the memory of the gateway")
        raise typer.Exit(2)
    if not Path(path).exists():
        err.print(f"[yellow]no pins at {escape(path)} yet[/] - list the tools through the gateway")
        raise typer.Exit(2)
    from .pins import ToolPins

    store = ToolPins(path)
    try:
        unknown = [name for name in accept or [] if store.get(name) is None]
        if unknown:
            raise typer.BadParameter(f"no pin for: {', '.join(unknown)}")
        for name in [p.name for p in store.all() if p.changed] if accept_all else accept or []:
            store.accept(name)
        rows = store.all()
    finally:
        store.close()
    if as_json:
        payload = [
            {
                "name": p.name,
                "changed": p.changed,
                "changed_fields": p.changed_fields,
                "pinned_at": p.pinned_at,
                "pinned": json.loads(p.pinned_definition),
                "latest": json.loads(p.seen_definition),
            }
            for p in rows
        ]
        sys.stdout.write(json.dumps(payload, indent=2) + "\n")
    else:
        table = Table(title=f"tool pins: {escape(path)}", box=box.ROUNDED)
        for col in ("tool", "pinned", "status"):
            table.add_column(col, overflow="fold")
        for p in rows:
            status = Text("changed: " + ", ".join(p.changed_fields), style="red")
            table.add_row(
                Text(p.name),
                datetime.fromtimestamp(p.pinned_at).strftime("%Y-%m-%d %H:%M"),
                status if p.changed else Text("ok", style="green"),
            )
        out.print(table)
        for p in rows:
            if p.changed:
                old, new = json.loads(p.pinned_definition), json.loads(p.seen_definition)
                for key in sorted({*old, *new}):
                    if old.get(key) != new.get(key):
                        # repr-like JSON: hidden characters in a definition show up escaped.
                        out.print(Text(f"{p.name} {json.dumps(key)}"), soft_wrap=True)
                        out.print(Text(f"  - {json.dumps(old.get(key))}"), soft_wrap=True)
                        out.print(Text(f"  + {json.dumps(new.get(key))}"), soft_wrap=True)
    if any(p.changed for p in rows):
        raise typer.Exit(1)


# ----------------------------------------------------------------- validate


@app.command()
def validate(config: ConfigOpt = Path("sentinel.yaml")) -> None:
    """Validate a sentinel.yaml and print the effective policy per agent."""
    cfg = _load(config)
    from .policy import PolicyEngine
    from .scanner import Scanner

    Scanner(cfg.scanner)  # validates detector names
    engine = PolicyEngine(cfg)
    table = Table(title=f"{config} is valid ✓", box=box.ROUNDED, title_style="bold green")
    for col in ("agent", "allow", "deny", "approval", "arg rules", "methods", "skills"):
        table.add_column(col, overflow="fold")

    def rules(allow: list[str], deny: list[str]) -> Text:
        parts = []
        if allow:
            parts.append("+" + ", +".join(dict.fromkeys(allow)))
        if deny:
            parts.append("-" + ", -".join(dict.fromkeys(deny)))
        return Text(", ".join(parts) or "-")

    for name in cfg.agents:
        eff = engine.effective_policy(name)
        table.add_row(
            escape(name) + (" [dim](default)[/]" if name == cfg.default_agent else ""),
            Text(", ".join(dict.fromkeys(eff.allow)) or "-"),
            Text(", ".join(dict.fromkeys(eff.deny)) or "-"),
            Text(", ".join(dict.fromkeys(eff.require_approval)) or "-"),
            str(sum(len(c) for _, c in eff.arguments)),
            rules(eff.method_allow, eff.method_deny),
            rules(eff.skill_allow, eff.skill_deny),
        )
    out.print(table)
    out.print(
        f"default_action=[bold]{cfg.default_action}[/]  "
        f"enforcement_mode=[bold]{cfg.enforcement_mode}[/]  hitl=[bold]{cfg.hitl.mode}[/]"
        f"{'' if cfg.hitl.enabled else ' (disabled)'}  "
        f"injection=[bold]{cfg.scanner.prompt_injection.action}[/]@"
        f"{cfg.scanner.prompt_injection.threshold}  audit=[bold]{cfg.audit.path}[/]"
    )


# ------------------------------------------------------------- check-policy


@app.command("check-policy")
def check_policy(
    config: Annotated[Path, typer.Argument(help="Path to sentinel.yaml.")] = Path("sentinel.yaml"),
    tools: Annotated[
        list[str] | None,
        typer.Option("--tool", "-t", help="Also show the decision for this tool (repeatable)."),
    ] = None,
    agent: Annotated[
        list[str] | None, typer.Option("--agent", "-a", help="Only these agents (repeatable).")
    ] = None,
) -> None:
    """Show each agent's effective allow/deny after inheritance.

    Deny always wins: a tool denied anywhere in an agent's inheritance chain
    stays denied even if the agent itself allows it. With [bold]--tool[/], prints
    the decision (allow / deny / approval) per agent for each tool, with no
    arguments.
    """
    cfg = _load(config)
    from .hitl import ApprovalGate
    from .policy import PolicyEngine

    engine = PolicyEngine(cfg)
    gate = ApprovalGate(cfg.hitl, approver=_NoopApprover())
    names = agent or list(cfg.agents)
    unknown = [n for n in names if n not in cfg.agents]
    if unknown:
        raise typer.BadParameter(f"unknown agent(s): {', '.join(unknown)}")

    table = Table(title=f"effective policy: {config}", box=box.ROUNDED)
    for col in ("agent", "inherits", "allow", "deny", "approval"):
        table.add_column(col, overflow="fold")
    for tool in tools or []:
        table.add_column(escape(tool), justify="center")
    marks = {"allow": "[green]allow[/]", "deny": "[red]deny[/]", "approval": "[yellow]approval[/]"}
    for name in names:
        eff = engine.effective_policy(name)
        row: list[str | Text] = [
            escape(name) + (" [dim](default)[/]" if name == cfg.default_agent else ""),
            Text(" > ".join(eff.chain[1:]) or "-"),
            Text(", ".join(dict.fromkeys(eff.allow)) or "-"),
            Text(", ".join(dict.fromkeys(eff.deny)) or "-"),
            Text(", ".join(dict.fromkeys(eff.require_approval)) or "-"),
        ]
        for tool in tools or []:
            decision = engine.evaluate(name, tool, {})
            if not decision.allowed and engine.enforcement_mode(name) == "shadow":
                row.append("[yellow]deny (shadow)[/]")
            elif not decision.allowed:
                row.append(marks["deny"])
            elif gate.approval_reason(tool, {}, decision):
                row.append(marks["approval"])
            else:
                row.append(marks["allow"])
        table.add_row(*row)
    out.print(table)
    out.print(
        f"default_action=[bold]{cfg.default_action}[/] (tools no rule matches)  "
        "deny wins over allow along the inheritance chain  "
        f"enforcement_mode=[bold]{cfg.enforcement_mode}[/] (shadow: denials are logged, "
        "not enforced)"
    )


# -------------------------------------------------------------------- check


@app.command()
def check(
    tool: Annotated[str, typer.Argument(help="Tool name.")],
    arguments: Annotated[str, typer.Argument(help="JSON object of arguments.")] = "{}",
    config: ConfigOpt = Path("sentinel.yaml"),
    agent: Annotated[str | None, typer.Option("--agent", "-a")] = None,
) -> None:
    """Dry-run: show what the gateway would decide for a call (no approval prompt, no audit)."""
    cfg = _load(config)
    from .hitl import ApprovalGate
    from .policy import PolicyEngine
    from .scanner import Scanner

    try:
        args = json.loads(arguments)
    except json.JSONDecodeError as exc:
        raise typer.BadParameter(f"arguments must be JSON: {exc}") from exc
    engine = PolicyEngine(cfg)
    who = agent or cfg.default_agent
    decision = engine.evaluate(who, tool, args)
    approval = ApprovalGate(cfg.hitl, approver=_NoopApprover()).approval_reason(
        tool, args, decision
    )
    scan = Scanner(cfg.scanner).scan_input(args)
    verdict = "require_approval" if decision.allowed and approval else decision.action.value
    style = {"allow": "green", "deny": "red", "require_approval": "yellow"}[verdict]
    reason = approval if approval and decision.allowed else decision.reason
    out.print(
        Panel(
            f"agent    {escape(engine.resolve_agent(who))}\n"
            f"decision [bold {style}]{verdict}[/]\n"
            f"reason   {escape(reason)}\n"
            f"rule     {escape(decision.rule or '-')}\n"
            f"forwarded args {escape(json.dumps(scan.payload))}",
            title=escape(tool),
            border_style=style,
        )
    )
    raise typer.Exit(0 if decision.allowed else 1)


class _NoopApprover:
    async def request_approval(self, request: Any) -> Any:  # pragma: no cover
        raise RuntimeError("dry run")


# --------------------------------------------------------------------- init

SAMPLE_CONFIG = """\
# mcp-rbac-gateway configuration. Docs: https://github.com/pavankalyan-Maturi/mcp-rbac-gateway
version: 1

# Agents not listed below are governed by this agent's policy.
default_agent: guest
# What happens to tools no allow/deny rule mentions.
default_action: deny

agents:
  guest:
    description: Unknown callers can only read.
    allow: ["read_*", "list_*", "search_*"]

  researcher:
    description: Read-only research agent.
    inherits: [guest]
    allow: ["fetch_url"]
    arguments:
      read_file:
        path:
          pattern: '/workspace/.*'     # must fully match
          deny_pattern: '\\.\\./'         # no path traversal
      fetch_url:
        url:
          pattern: 'https://.*'
    skills:                          # MCP skills extension: globs on skill://<path>/SKILL.md
      allow: ["research/*"]
    methods:                         # any JSON-RPC method except tools/call
      deny: ["tasks/cancel"]

  operator:
    description: Can change things, with a human in the loop.
    inherits: [researcher]
    allow: ["*"]
    deny: ["drop_database"]
    require_approval: ["delete_*", "write_file", "send_email"]
    token_env: OPERATOR_TOKEN        # HTTP proxy: X-Sentinel-Token must match

scanner:
  redact_inputs: true
  redact_outputs: true
  custom_patterns:
    - name: employee_id
      pattern: 'EMP-\\d{6}'
  prompt_injection:
    action: block                    # or "warn"
    threshold: 0.7

hitl:
  mode: cli                          # cli | webhook | auto_approve | auto_deny
  timeout_seconds: 120
  # store: postgres                 # memory | sqlite | redis | postgres (shared by replicas)
  # store_url: ${SENTINEL_DATABASE_URL}
  tools: ["shell_exec"]
  rules:
    - tool: run_sql
      when: { query: '(?i)\\b(drop|delete|truncate|alter)\\b' }
      reason: destructive SQL
  webhook:
    url: ${SENTINEL_WEBHOOK_URL:-}
    callback_base_url: http://127.0.0.1:8765

audit:
  path: .sentinel/audit.db
  log_arguments: true
  # strict: true                    # refuse a call that cannot be recorded first

tasks:
  bind_to_agent: true                # only the creating agent may poll/cancel a task
  # store: redis                    # share task ownership across replicas ([redis] extra)
  # store_url: ${SENTINEL_REDIS_URL}

upstream:
  command: ["python", "-m", "my_mcp_server"]
  # url: http://127.0.0.1:8000/mcp

tools:
  pinning: warn                      # off | warn | block tools whose definition changes
  # pins_path: .sentinel/pins.db     # remember pins across restarts (one file per server)
  # require_listed: true             # refuse tools the server has not listed yet
"""


@app.command()
def init(
    path: Annotated[Path, typer.Argument(help="Where to write the config.")] = Path(
        "sentinel.yaml"
    ),
    force: Annotated[
        bool, typer.Option("--force", "-f", help="Overwrite an existing file.")
    ] = False,
) -> None:
    """Write a commented starter sentinel.yaml."""
    if path.exists() and not force:
        err.print(f"[yellow]{path} already exists[/] (use --force to overwrite)")
        raise typer.Exit(1)
    path.write_text(SAMPLE_CONFIG, encoding="utf-8")
    SentinelConfig.from_yaml_string(SAMPLE_CONFIG)  # sanity check
    out.print(f"[green]wrote[/] {path}. Next: [bold]mcp-rbac-gateway validate -c {path}[/]")


def main() -> None:  # pragma: no cover - console script entry point
    app()


if __name__ == "__main__":  # pragma: no cover
    main()
