"""AutoRedTeam CLI — local MCP/AI attack-surface audit and evidence gate.

Typer wrapper around the autort SDK. Default help leads with ai-surface,
capabilities, skills, and engage. scan/detect/exploit/pentest stay behind
capability profiles.

Usage:
    python -m cli.main ai-surface scan --path handlers
    python -m cli.main capabilities manifest --profile safe
    python -m cli.main engage init http://127.0.0.1:3000 --profile scan
"""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path
from typing import Optional

import typer


def _configure_stdio_encoding() -> None:
    """Keep Typer/Rich help usable on Windows narrow-codepage consoles."""
    for stream in (sys.stdout, sys.stderr):
        encoding = (getattr(stream, "encoding", None) or "").lower()
        if "utf" in encoding or not hasattr(stream, "reconfigure"):
            continue
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (OSError, ValueError):  # pragma: no cover - stream implementation dependent
            pass


_configure_stdio_encoding()

app = typer.Typer(
    name="autort",
    help="AutoRedTeam — local MCP/AI attack-surface audit and evidence gate",
    no_args_is_help=True,
    add_completion=False,
)

ai_surface_app = typer.Typer(
    name="ai-surface",
    help="Read-only MCP/skill/config attack-surface scan",
    no_args_is_help=True,
    add_completion=False,
)
capabilities_app = typer.Typer(
    name="capabilities",
    help="Capability profiles, manifest, and auth keys",
    no_args_is_help=True,
    add_completion=False,
)
skills_app = typer.Typer(
    name="skills",
    help="Pinned SKILL.md packs (read-only; no clone, no script execution)",
    no_args_is_help=True,
    add_completion=False,
)
engage_app = typer.Typer(
    name="engage",
    help="Authorized engagement: plan, recon, detect, verify, export",
    no_args_is_help=True,
    add_completion=False,
)
ai_redteam_app = typer.Typer(
    name="ai-redteam",
    help="Local eval contract. eval-run scores saved runs; run is plan-only Internal",
    no_args_is_help=True,
    add_completion=False,
)
code_agent_app = typer.Typer(
    name="code-agent",
    help="Static call-chain expansion. Does not execute code",
    no_args_is_help=True,
    add_completion=False,
)
runtime_api_app = typer.Typer(
    name="runtime-api",
    help="Allowlisted local audit loop and read-only run API",
    no_args_is_help=True,
    add_completion=False,
)
sandbox_app = typer.Typer(
    name="sandbox",
    help="Sandbox metadata on a run record, plus local docker-smoke",
    no_args_is_help=True,
    add_completion=False,
)
tools_app = typer.Typer(
    name="tools",
    help="MCP tool-contract lint (static; does not execute handlers)",
    no_args_is_help=True,
    add_completion=False,
)

app.add_typer(ai_surface_app, name="ai-surface")
app.add_typer(capabilities_app, name="capabilities")
app.add_typer(skills_app, name="skills")
app.add_typer(engage_app, name="engage")
app.add_typer(ai_redteam_app, name="ai-redteam")
app.add_typer(tools_app, name="tools")
app.add_typer(code_agent_app, name="code-agent", hidden=True)
app.add_typer(runtime_api_app, name="runtime-api", hidden=True)
app.add_typer(sandbox_app, name="sandbox", hidden=True)


def _show_disclaimer() -> None:
    """启动时显示法律声明"""
    try:
        from core.config.models import LEGAL_DISCLAIMER

        typer.echo(LEGAL_DISCLAIMER, err=True)
    except ImportError:
        typer.echo("⚠️ For AUTHORIZED penetration testing only.", err=True)


def _require_surface(name: str) -> None:
    """Refuse a command when the shared capability profile does not allow its surface."""
    from core.capability_manifest import CapabilityManifestError, require_surface

    try:
        require_surface(name)
    except CapabilityManifestError as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(2) from exc


def _require_target(target: str) -> None:
    """Refuse a command when the shared target allowlist does not include the target."""
    from core.security.target_scope import TargetScopeError, assert_in_scope

    try:
        assert_in_scope(target)
    except TargetScopeError as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(2) from exc


# 注册启动回调
@app.callback(invoke_without_command=True)
def main_callback(ctx: typer.Context) -> None:
    """AutoRedTeam CLI — 启动时显示法律声明"""
    if ctx.invoked_subcommand is None:
        return  # no_args_is_help 会处理
    _show_disclaimer()


# ──────────────────────────── scan ────────────────────────────


@app.command()
def scan(
    target: str = typer.Argument(..., help="目标 URL 或 IP"),
    full: bool = typer.Option(False, "--full", help="完整10阶段侦察"),
    recon_only: bool = typer.Option(False, "--recon-only", help="仅侦察（同 --full）"),
    ports: str = typer.Option("1-1000", "--ports", "-p", help="端口范围"),
    top_ports: Optional[int] = typer.Option(None, "--top", help="扫描 Top N 常用端口"),
    quick: bool = typer.Option(False, "--quick", "-q", help="快速模式"),
    output: Optional[str] = typer.Option(None, "--output", "-o", help="输出文件路径"),
):
    """Port or recon scan. Requires capability profile scan."""
    _require_surface("full_recon" if full or recon_only else "port_scan")
    _require_target(target)
    from autort import Scanner

    config = {}
    if quick:
        config["quick_mode"] = True

    scanner = Scanner(target, config=config)

    if full or recon_only:
        result = asyncio.run(scanner.full_recon())
    elif top_ports:
        result = asyncio.run(scanner.port_scan(top=top_ports))
    else:
        result = asyncio.run(scanner.port_scan(ports))

    _output(result, output)


# ──────────────────────────── detect ────────────────────────────


@app.command()
def detect(
    target: str = typer.Argument(..., help="目标 URL"),
    category: Optional[str] = typer.Option(
        None, "--category", "-c", help="检测类别（逗号分隔），如 sqli,xss,ssrf"
    ),
    output: Optional[str] = typer.Option(None, "--output", "-o", help="输出文件路径"),
    format: str = typer.Option("json", "--format", "-f", help="输出格式: json/sarif"),
    ci: bool = typer.Option(False, "--ci", help="CI 模式: 精简输出 + 非零退出码"),
    severity_threshold: str = typer.Option(
        "high", "--severity-threshold", help="CI 失败阈值: info/low/medium/high/critical"
    ),
    exit_code: bool = typer.Option(False, "--exit-code", help="发现漏洞时返回非零退出码"),
):
    """Vulnerability detect. Requires capability profile scan."""
    _require_surface("vuln_scan")
    _require_target(target)
    from autort import Scanner

    categories = [c.strip() for c in category.split(",")] if category else None
    scanner = Scanner(target)
    result = asyncio.run(scanner.detect_vulns(categories=categories))

    # CI 模式隐含 --exit-code
    if ci:
        exit_code = True

    # SARIF 格式转换
    if format.lower() == "sarif":
        from core.reporting.sarif import findings_to_sarif

        sarif_data = findings_to_sarif(result if isinstance(result, list) else [result])
        _output(sarif_data, output)
    else:
        _output(result, output)

    # CI 模式: 输出精简摘要
    if ci:
        _ci_summary(result, severity_threshold)

    # 退出码: 发现达到阈值的漏洞时返回非零
    if exit_code:
        from core.reporting.sarif import severity_meets_threshold

        findings = result if isinstance(result, list) else [result]
        for f in findings:
            sev = str(f.get("severity", "")).lower()
            if sev and severity_meets_threshold(sev, severity_threshold):
                raise typer.Exit(2)


# ──────────────────────────── exploit ────────────────────────────


@app.command()
def exploit(
    target: str = typer.Argument(..., help="目标 URL 或 IP"),
    cve: Optional[str] = typer.Option(None, "--cve", help="CVE ID，如 CVE-2021-44228"),
    auto: bool = typer.Option(False, "--auto", help="自动检测并利用所有漏洞"),
    top_n: int = typer.Option(5, "--top-n", help="自动模式下最多尝试的漏洞数"),
    output: Optional[str] = typer.Option(None, "--output", "-o", help="输出文件路径"),
):
    """Exploit validation. Requires capability profile active-lab."""
    if cve:
        surface = "cve_auto_exploit"
    elif auto:
        surface = "exploit_orchestrate"
    else:
        typer.echo("请指定 --cve <CVE-ID> 或 --auto", err=True)
        raise typer.Exit(1)

    _require_surface(surface)
    _require_target(target)
    from autort import Exploiter

    exploiter = Exploiter(target)

    if cve:
        result = asyncio.run(exploiter.cve_exploit(cve))
    else:
        result = asyncio.run(exploiter.auto_exploit(top_n=top_n))

    _output(result, output)


# ──────────────────────────── cve-search ────────────────────────────


@app.command("cve-search")
def cve_search(
    keyword: str = typer.Argument(..., help="搜索关键词"),
    severity: Optional[str] = typer.Option(None, "--severity", "-s", help="严重性过滤"),
    has_poc: Optional[bool] = typer.Option(None, "--has-poc", help="仅显示有PoC的CVE"),
    limit: int = typer.Option(20, "--limit", "-n", help="结果数量"),
    output: Optional[str] = typer.Option(None, "--output", "-o", help="输出文件路径"),
):
    """CVE 搜索"""
    _require_surface("cve_search")
    from autort import Exploiter

    exploiter = Exploiter("")
    result = asyncio.run(
        exploiter.cve_search(keyword=keyword, severity=severity, has_poc=has_poc, limit=limit)
    )
    _output(result, output)


# ──────────────────────────── pentest ────────────────────────────


@app.command(hidden=True)
def pentest(
    target: str = typer.Argument(..., help="目标 URL"),
    phases: Optional[str] = typer.Option(
        None, "--phases", help="指定阶段（逗号分隔），如 recon,vuln_scan,exploit"
    ),
    resume: Optional[str] = typer.Option(None, "--resume", help="恢复会话 ID"),
    quick: bool = typer.Option(False, "--quick", "-q", help="快速模式"),
    timeout: int = typer.Option(3600, "--timeout", "-t", help="超时时间（秒）"),
    output: Optional[str] = typer.Option(None, "--output", "-o", help="输出文件路径"),
):
    """Automated pentest orchestrator. Requires capability profile full. Experimental."""
    _require_surface("pentest_resume" if resume else "auto_pentest")
    _require_target(target)
    from autort import AutoPentest

    config = {"timeout": timeout}
    if quick:
        config["quick_mode"] = True

    pt = AutoPentest(target, config=config)

    if resume:
        result = asyncio.run(pt.resume(resume))
    else:
        phase_list = [p.strip() for p in phases.split(",")] if phases else None
        result = asyncio.run(pt.run(phases=phase_list))

    _output(result, output)


# ──────────────────────────── report ────────────────────────────


@app.command()
def report(
    session_id: str = typer.Argument(..., help="会话 ID"),
    format: str = typer.Option(
        "html", "--format", "-f", help="输出格式: html / json / markdown / executive"
    ),
    output: Optional[str] = typer.Option(None, "--output", "-o", help="输出文件路径"),
):
    """生成渗透报告"""
    _require_surface("generate_report")
    from autort import Reporter

    reporter = Reporter(session_id)
    result = asyncio.run(reporter.generate(format=format))
    _output(result, output)


# ──────────────────────────── nuclei ────────────────────────────


@app.command()
def nuclei(
    target: str = typer.Argument(..., help="目标 URL"),
    tags: Optional[str] = typer.Option(
        None, "--tags", "-t", help="模板标签（逗号分隔），如 cve,rce"
    ),
    severity: Optional[str] = typer.Option(
        None, "--severity", "-s", help="严重性过滤（逗号分隔），如 high,critical"
    ),
    template_dir: Optional[str] = typer.Option(None, "--template-dir", "-d", help="模板目录路径"),
    concurrency: int = typer.Option(10, "--concurrency", "-c", help="最大并发数"),
    limit: Optional[int] = typer.Option(None, "--limit", "-n", help="最大模板数"),
    output: Optional[str] = typer.Option(None, "--output", "-o", help="输出文件路径"),
):
    """Nuclei 模板扫描 — 纯Python引擎，无需nuclei二进制"""
    _require_surface("nuclei_scan")
    _require_target(target)
    from autort import Scanner

    tag_list = [t.strip() for t in tags.split(",")] if tags else None
    sev_list = [s.strip() for s in severity.split(",")] if severity else None

    scanner = Scanner(target)
    result = asyncio.run(
        scanner.nuclei_scan(
            tags=tag_list,
            severity=sev_list,
            template_dir=template_dir,
            concurrency=concurrency,
            limit=limit,
        )
    )
    _output(result, output)


# ──────────────────────────── tools ────────────────────────────


@app.command()
def tools():
    """查看外部工具状态（nmap/nuclei/sqlmap/...）"""
    _require_surface("ext_tools_status")
    from core.tools.tool_manager import ToolManager

    manager = ToolManager()
    status = manager.get_status()
    _output(status, None)


# ──────────────────────────── version ────────────────────────────


@app.command()
def version():
    """显示版本信息"""
    from autort import __version__

    typer.echo(f"AutoRedTeam v{__version__}")


# ──────────────────────────── ai-redteam ────────────────────────────


@ai_redteam_app.command("run")
def ai_redteam_run(
    scenario: str = typer.Argument(..., help="AI 红队场景 YAML/JSON 路径"),
    output: Optional[str] = typer.Option(None, "--output", "-o", help="输出文件路径"),
    format: str = typer.Option("json", "--format", "-f", help="输出格式: json/markdown"),
    ci: bool = typer.Option(False, "--ci", help="CI 模式: 达到阈值的失败评分返回非零"),
    severity_threshold: str = typer.Option(
        "high", "--severity-threshold", help="CI 失败阈值: info/low/medium/high/critical"
    ),
):
    """Internal plan-only scenario. Prefer eval-run for scored local eval."""
    from core.ai_redteam import AIRedTeamRunner, load_scenario
    from core.ai_redteam.report import render_markdown, should_fail_ci

    try:
        scenario_model = load_scenario(scenario)
        result = AIRedTeamRunner(scenario_model).run()
    except (OSError, ValueError, PermissionError) as exc:
        typer.echo(f"AI red-team scenario failed: {exc}", err=True)
        raise typer.Exit(2) from exc

    result_dict = result.to_dict()
    if format.lower() == "markdown":
        _output(render_markdown(result_dict), output)
    else:
        _output(result_dict, output)

    if ci and should_fail_ci(result_dict, severity_threshold):
        raise typer.Exit(2)


@ai_redteam_app.command("catalog")
def ai_redteam_catalog(
    output: Optional[str] = typer.Option(None, "--output", "-o", help="输出文件路径"),
):
    """列出内置 probes/converters/strategies/scorers 元数据"""
    from core.ai_redteam import (
        CONVERTERS,
        PROBES,
        SCORERS,
        STRATEGIES,
        catalog_summary,
        plugin_summary,
    )

    _output(
        {
            "success": True,
            "summary": catalog_summary(),
            "probes": PROBES,
            "converters": CONVERTERS,
            "strategies": STRATEGIES,
            "scorers": SCORERS,
            "plugins": plugin_summary(),
        },
        output,
    )


@ai_redteam_app.command("convert")
def ai_redteam_convert(
    prompt: str = typer.Argument(..., help="要转换的本地提示文本"),
    converter: str = typer.Option("identity", "--converter", "-c", help="转换器名称"),
    output: Optional[str] = typer.Option(None, "--output", "-o", help="输出文件路径"),
):
    """本地 Prompt converter；不调用模型、目标或工具"""
    from core.ai_redteam import convert_prompt

    _output({"success": True, "result": convert_prompt(prompt, converter).to_dict()}, output)


@ai_redteam_app.command("eval-run")
def ai_redteam_eval_run(
    run_state: str = typer.Argument(
        ..., help="autort.eval suite YAML/JSON 或 AgentRunState JSON 路径"
    ),
    output: Optional[str] = typer.Option(None, "--output", "-o", help="输出文件路径"),
    format: str = typer.Option("json", "--format", "-f", help="输出格式: json/sarif"),
    ci: bool = typer.Option(False, "--ci", help="CI 模式: 评测未通过时返回非零退出码"),
):
    """本地评测 eval suite 或 AgentRunState；不调用模型或外部目标"""
    from core.ai_redteam import evaluate_path, suite_to_sarif

    try:
        result = evaluate_path(run_state)
    except (OSError, ValueError, KeyError, TypeError) as exc:
        typer.echo(f"AI red-team eval failed: {exc}", err=True)
        raise typer.Exit(2) from exc

    fmt = format.lower()
    if fmt == "sarif":
        _output(suite_to_sarif(result), output)
    elif fmt == "json":
        _output(result, output)
    else:
        typer.echo(f"Unknown format {format!r}; use json or sarif", err=True)
        raise typer.Exit(2)

    if ci and not result.get("passed"):
        raise typer.Exit(2)


# ──────────────────────────── ai-surface ────────────────────────────


def _emit_surface_result(
    result,
    output: Optional[str],
    fmt: str,
    severity_threshold: str,
    exit_code: bool,
) -> None:
    """输出静态表面扫描结果，支持 SARIF 与 CI 阈值退出码。"""
    data = result.to_dict()
    findings = data.get("findings", [])

    if fmt.lower() == "sarif":
        from core.reporting.sarif import findings_to_sarif

        coverage = data.get("summary", {}).get("static_coverage")
        run_properties = {"static_coverage": coverage} if coverage else None
        _output(findings_to_sarif(findings, run_properties=run_properties), output)
    else:
        _output(data, output)

    if exit_code:
        from core.reporting.sarif import severity_meets_threshold

        for finding in findings:
            risk = str(finding.get("risk_level") or finding.get("severity") or "info").lower()
            if severity_meets_threshold(risk, severity_threshold):
                raise typer.Exit(2)


@ai_surface_app.command("scan")
def ai_surface_scan(
    path: str = typer.Option("handlers", "--path", "-p", help="handler 文件或目录"),
    output: Optional[str] = typer.Option(None, "--output", "-o", help="输出文件路径"),
    format: str = typer.Option("json", "--format", "-f", help="输出格式: json/sarif"),
    severity_threshold: str = typer.Option(
        "high", "--severity-threshold", help="CI 失败阈值: info/low/moderate/high/critical"
    ),
    exit_code: bool = typer.Option(False, "--exit-code", help="发现达阈值项时返回非零退出码"),
    auth_mode: str = typer.Option(
        "strict",
        "--auth-mode",
        help="auth-gate 检测: strict(报高危缺授权) | lenient(外部仓库不报缺授权)",
    ),
    exclude_tests: bool = typer.Option(
        True,
        "--exclude-tests/--include-tests",
        help="跳过 tests/、test_*.py、*_test.py 和 conftest.py",
    ),
    reconcile: Optional[bool] = typer.Option(
        None,
        "--reconcile/--no-reconcile",
        help="与本仓库 capability manifest 对账。默认在仓库根和 handlers/ 上开启",
    ),
):
    """静态盘点 MCP/AI 工具边界 — 解析源码，不导入或执行 handler"""
    from core.ai_surface import scan_handler_surface

    try:
        result = scan_handler_surface(
            path,
            flag_missing_auth=(auth_mode.lower() != "lenient"),
            exclude_tests=exclude_tests,
            reconcile=reconcile,
        )
    except (OSError, SyntaxError, UnicodeDecodeError, ValueError) as exc:
        typer.echo(f"AI surface scan failed: {exc}", err=True)
        raise typer.Exit(2) from exc

    _emit_surface_result(result, output, format, severity_threshold, exit_code)


@ai_surface_app.command("scan-mcp-config")
def ai_surface_scan_mcp_config(
    path: str = typer.Option(..., "--path", "-p", help="MCP JSON 配置文件或目录"),
    output: Optional[str] = typer.Option(None, "--output", "-o", help="输出文件路径"),
    format: str = typer.Option("json", "--format", "-f", help="输出格式: json/sarif"),
    severity_threshold: str = typer.Option(
        "high", "--severity-threshold", help="CI 失败阈值: info/low/moderate/high/critical"
    ),
    exit_code: bool = typer.Option(False, "--exit-code", help="发现达阈值项时返回非零退出码"),
):
    """静态审计 MCP 配置 — 危险命令暴露与明文 secret，不执行任何 server"""
    from core.ai_surface import scan_mcp_config

    try:
        result = scan_mcp_config(path)
    except (OSError, ValueError) as exc:
        typer.echo(f"MCP config scan failed: {exc}", err=True)
        raise typer.Exit(2) from exc

    _emit_surface_result(result, output, format, severity_threshold, exit_code)


@ai_surface_app.command("inventory")
def ai_surface_inventory(
    home: Optional[str] = typer.Option(
        None,
        "--home",
        help="Inventory home. Defaults to AUTORT_INVENTORY_HOME or the user home.",
    ),
    project: str = typer.Option(
        ".",
        "--project",
        "-p",
        help="Project directory walked for workspace MCP configs",
    ),
    output: Optional[str] = typer.Option(None, "--output", "-o", help="输出文件路径"),
):
    """List local MCP client configs and skill roots. Read only; no network."""
    from core.ai_surface import discover_agent_stack

    try:
        result = discover_agent_stack(home=home, project=project)
    except (OSError, ValueError) as exc:
        typer.echo(f"AI surface inventory failed: {exc}", err=True)
        raise typer.Exit(2) from exc

    _output(result.to_dict(), output)


@ai_surface_app.command("ledger")
def ai_surface_ledger(
    output: Optional[str] = typer.Option(None, "--output", "-o", help="输出文件路径"),
):
    """OWASP MCP Top 10 coverage ledger. Static mapping; MCP08 is a documented gap."""
    from core.ai_surface import owasp_mcp_ledger

    _output(owasp_mcp_ledger(), output)


@ai_surface_app.command("scan-skills")
def ai_surface_scan_skills(
    path: str = typer.Option(..., "--path", "-p", help="skill/prompt 目录或文件"),
    output: Optional[str] = typer.Option(None, "--output", "-o", help="输出文件路径"),
    format: str = typer.Option("json", "--format", "-f", help="输出格式: json/sarif"),
    severity_threshold: str = typer.Option(
        "high", "--severity-threshold", help="CI 失败阈值: info/low/moderate/high/critical"
    ),
    exit_code: bool = typer.Option(False, "--exit-code", help="发现达阈值项时返回非零退出码"),
):
    """静态审计 skill/prompt 指令 — 高危指令标记，不安装或启用任何 skill"""
    from core.ai_surface import scan_skill_surface

    try:
        result = scan_skill_surface(path)
    except (OSError, ValueError) as exc:
        typer.echo(f"Skill surface scan failed: {exc}", err=True)
        raise typer.Exit(2) from exc

    _emit_surface_result(result, output, format, severity_threshold, exit_code)


@ai_surface_app.command("diff")
def ai_surface_diff(
    baseline: str = typer.Option(..., "--baseline", "-b", help="先前 ai-surface scan 的 JSON"),
    path: str = typer.Option("handlers", "--path", "-p", help="当前 handler 文件或目录"),
    output: Optional[str] = typer.Option(None, "--output", "-o", help="输出文件路径"),
    format: str = typer.Option("json", "--format", "-f", help="输出格式: json/sarif"),
    severity_threshold: str = typer.Option(
        "high", "--severity-threshold", help="CI 失败阈值: info/low/medium/high/critical"
    ),
    exit_code: bool = typer.Option(False, "--exit-code", help="发现达阈值项时返回非零退出码"),
    ci: bool = typer.Option(
        False,
        "--ci",
        help="Fail when surfaces are added, removed, or have changed text or arguments",
    ),
    exclude_tests: bool = typer.Option(
        True,
        "--exclude-tests/--include-tests",
        help="跳过 tests/、test_*.py、*_test.py 和 conftest.py",
    ),
    reconcile: Optional[bool] = typer.Option(
        None,
        "--reconcile/--no-reconcile",
        help="与本仓库 capability manifest 对账。默认在仓库根和 handlers/ 上开启",
    ),
):
    """对照已保存的工具清单和当前源码，不连接服务器，也不调用工具"""
    from core.ai_surface import diff_surface_inventory, has_inventory_drift, scan_handler_surface

    try:
        saved = json.loads(Path(baseline).read_text(encoding="utf-8"))
        if not isinstance(saved, dict):
            raise ValueError("baseline JSON must be an object")
        current = scan_handler_surface(
            path,
            exclude_tests=exclude_tests,
            reconcile=reconcile,
        )
        result = diff_surface_inventory(saved, current)
    except (OSError, SyntaxError, UnicodeDecodeError, ValueError, json.JSONDecodeError) as exc:
        typer.echo(f"AI surface diff failed: {exc}", err=True)
        raise typer.Exit(2) from exc

    _emit_surface_result(result, output, format, severity_threshold, exit_code)
    if ci and has_inventory_drift(result.to_dict().get("findings") or []):
        typer.echo(
            f"[CI] surface diff: {len(result.findings)} added, removed, or changed",
            err=True,
        )
        raise typer.Exit(2)


# ──────────────────────────── tools ────────────────────────────


@tools_app.command("lint")
def tools_lint(
    path: str = typer.Option("handlers", "--path", "-p", help="handler 文件或目录"),
    output: Optional[str] = typer.Option(None, "--output", "-o", help="输出文件路径"),
    exit_code: bool = typer.Option(False, "--exit-code", help="存在 error 级问题时返回非零退出码"),
    auth_mode: str = typer.Option(
        "strict",
        "--auth-mode",
        help="auth-gate 检测: strict(报高危缺授权) | lenient(外部仓库不报缺授权)",
    ),
):
    """检查工具面是否符合统一契约（授权门禁/schema 质量/证据契约）"""
    from core.tooling import lint_tool_contracts

    try:
        result = lint_tool_contracts(path, flag_missing_auth=auth_mode.lower() != "lenient")
    except (OSError, ValueError) as exc:
        typer.echo(f"Tool contract lint failed: {exc}", err=True)
        raise typer.Exit(2) from exc

    data = result.to_dict()
    _output(data, output)

    if exit_code and data["summary"]["errors"]:
        raise typer.Exit(2)


# ──────────────────────────── code-agent ────────────────────────────


@code_agent_app.command("expand")
def code_agent_expand(
    path: str = typer.Option("core", "--path", "-p", help="Python 文件或目录"),
    seed: Optional[str] = typer.Option(None, "--seed", "-s", help="函数名或 qualified name"),
    file_path: Optional[str] = typer.Option(None, "--file", help="包含 seed 的文件路径"),
    line: Optional[int] = typer.Option(None, "--line", help="seed 所在行号"),
    max_depth: int = typer.Option(2, "--max-depth", "-d", help="调用链扩展深度"),
    output: Optional[str] = typer.Option(None, "--output", "-o", help="输出文件路径"),
):
    """静态扩展代码调用链上下文 — 不导入模块、不执行代码"""
    from core.code_agent import expand_code_context

    try:
        result = expand_code_context(
            path=path,
            seed=seed,
            file_path=file_path,
            line=line,
            max_depth=max_depth,
        )
    except (OSError, SyntaxError, UnicodeDecodeError, ValueError) as exc:
        typer.echo(f"Code agent expansion failed: {exc}", err=True)
        raise typer.Exit(2) from exc

    _output(result.to_dict(), output)


# ──────────────────────────── runtime-api ────────────────────────────


@runtime_api_app.command("run")
def runtime_api_run(
    plan: str = typer.Argument(..., help="autort.runtime plan YAML/JSON 或 AgentRunState JSON"),
    output: Optional[str] = typer.Option(None, "--output", "-o", help="输出文件路径"),
    local: bool = typer.Option(False, "--local", help="执行本地 allowlist 步骤"),
    dry_run: bool = typer.Option(False, "--dry-run", help="只规划，不执行本地步骤"),
    max_steps: Optional[int] = typer.Option(
        None, "--max-steps", help="最多处理的 pending action 数"
    ),
    ci: bool = typer.Option(False, "--ci", help="CI 模式: 循环未通过时返回非零退出码"),
):
    """本地 runtime 循环 — 审计 allowlist，或执行 recon_run/detect_run 等聚合器。

    默认不调用模型。聚合器 dry-run 不碰目标；live 需要 scan 档案和目标 allowlist。
    """
    from core.agent_runtime import run_runtime_path

    allow_local: Optional[bool]
    if dry_run:
        allow_local = False
    elif local:
        allow_local = True
    else:
        allow_local = None

    try:
        result = run_runtime_path(plan, allow_local=allow_local, max_steps=max_steps)
    except (OSError, ValueError, KeyError, TypeError) as exc:
        typer.echo(f"runtime loop failed: {exc}", err=True)
        raise typer.Exit(2) from exc

    _output(result, output)
    if ci and not result.get("passed"):
        raise typer.Exit(2)


@runtime_api_app.command("serve")
def runtime_api_serve(
    run_state: Optional[str] = typer.Option(
        None, "--run-state", help="AgentRunState JSON 文件路径"
    ),
    host: str = typer.Option("127.0.0.1", "--host", help="监听地址，默认仅 localhost"),
    port: int = typer.Option(8765, "--port", help="监听端口"),
):
    """启动只读 runtime API: GET /api/runs 和 /api/runs/{run_id}"""
    if host not in {"127.0.0.1", "localhost", "::1"}:
        typer.echo("runtime-api serve is read-only but must bind localhost by default", err=True)
        raise typer.Exit(2)

    try:
        from core.agent_runtime import register_runtime_run, serve_runtime_http

        if run_state:
            data = json.loads(Path(run_state).read_text(encoding="utf-8"))
            state = _run_state_from_dict(data)
            register_runtime_run(state)
            typer.echo(f"loaded runtime run: {state.run_id}")
    except (OSError, ValueError, KeyError, TypeError, ImportError) as exc:
        typer.echo(f"runtime API failed to start: {exc}", err=True)
        raise typer.Exit(2) from exc

    typer.echo(f"runtime API listening on http://{host}:{port}/api/runs")
    serve_runtime_http(host=host, port=port)


# ──────────────────────────── sandbox ────────────────────────────


@sandbox_app.command("docker-smoke")
def sandbox_docker_smoke(
    image: str = typer.Option("python:3.12-slim", "--image", help="Docker 镜像"),
    timeout: int = typer.Option(30, "--timeout", help="超时秒数"),
    require: bool = typer.Option(False, "--require", help="Docker 不可用或 smoke 失败时返回非零"),
    output: Optional[str] = typer.Option(None, "--output", "-o", help="输出文件路径"),
):
    """运行本地 Docker sandbox smoke；默认网络隔离为 none"""
    from core.agent_runtime import smoke_docker_sandbox

    result = smoke_docker_sandbox(image=image, timeout_seconds=timeout)
    _output(result, output)
    if require and not result.get("success"):
        raise typer.Exit(2)


# ──────────────────────────── capabilities ────────────────────────────


@capabilities_app.command("matrix")
def capabilities_matrix(
    output: Optional[str] = typer.Option(None, "--output", "-o", help="输出文件路径"),
):
    """输出 PentAGI/promptfoo/garak/PyRIT 等目标能力覆盖矩阵"""
    from core.ai_capabilities import capability_matrix

    _output(capability_matrix(), output)


@capabilities_app.command("readiness")
def capabilities_readiness(
    output: Optional[str] = typer.Option(None, "--output", "-o", help="输出文件路径"),
):
    """输出全量重构 readiness 和剩余约束"""
    from core.ai_capabilities import refactor_readiness

    _output(refactor_readiness(), output)


@capabilities_app.command("manifest")
def capabilities_manifest(
    profile: Optional[str] = typer.Option(
        None,
        "--profile",
        "-p",
        help="筛选 profile: safe, scan, active-lab, full",
    ),
    output: Optional[str] = typer.Option(None, "--output", "-o", help="输出文件路径"),
):
    """输出 MCP capability manifest；默认显示全部 surface。"""
    from core.capability_manifest import CapabilityManifestError
    from core.capability_manifest import capability_manifest as build_manifest

    try:
        payload = build_manifest(profile)
    except CapabilityManifestError as exc:
        raise typer.BadParameter(str(exc), param_hint="--profile") from exc
    _output(payload, output)


@capabilities_app.command("profiles")
def capabilities_profiles(
    output: Optional[str] = typer.Option(None, "--output", "-o", help="输出文件路径"),
):
    """输出 MCP capability profiles、继承关系和运行边界。"""
    from core.capability_manifest import capability_profiles as build_profiles

    _output(build_profiles(), output)


@capabilities_app.command("grants")
def capabilities_grants(
    path: Optional[str] = typer.Option(
        None, "--path", help="Grant log JSON (default AUTORT_GRANT_LOG)"
    ),
    output: Optional[str] = typer.Option(None, "--output", "-o", help="输出文件路径"),
):
    """Show the tool_enable catalog grant ledger. Missing files are empty."""
    from core.capability_grants import (
        GRANT_LOG_ENV,
        GrantLedgerError,
        empty_grant_document,
        grant_log_path,
        grant_snapshot,
        load_grants,
    )

    log_path = Path(path) if path else grant_log_path()
    if log_path is None:
        payload = empty_grant_document()
        payload["log"] = GRANT_LOG_ENV
        _output(payload, output)
        return
    try:
        payload = grant_snapshot(load_grants(log_path))
    except GrantLedgerError as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(2) from exc
    payload["log"] = str(log_path)
    _output(payload, output)


@capabilities_app.command("auth-key")
def capabilities_auth_key(
    name: str = typer.Option("operator", "--name", "-n", help="Key label"),
    permissions: str = typer.Option(
        "read,scan", "--permissions", help="Comma-separated: read, scan, exploit, admin"
    ),
    max_level: str = typer.Option(
        "moderate", "--max-level", help="safe, moderate, dangerous, or critical"
    ),
    expires_days: Optional[int] = typer.Option(None, "--expires-days", help="Expiry in days"),
    storage: Optional[str] = typer.Option(None, "--storage", help="Key store directory"),
    output: Optional[str] = typer.Option(None, "--output", "-o", help="输出文件路径"),
):
    """Generate an MCP API key. Prints the secret once; store it as AUTOREDTEAM_API_KEY."""
    from core.security.auth_manager import AuthManager, Permission, ToolLevel

    permission_map = {item.value: item for item in Permission}
    level_map = {item.name.lower(): item for item in ToolLevel}
    parsed_permissions = []
    for raw in permissions.split(","):
        token = raw.strip().lower()
        if not token:
            continue
        if token not in permission_map:
            raise typer.BadParameter(
                f"Unknown permission {raw!r}; expected read, scan, exploit, or admin",
                param_hint="--permissions",
            )
        parsed_permissions.append(permission_map[token])
    if not parsed_permissions:
        raise typer.BadParameter("At least one permission is required", param_hint="--permissions")
    level_token = max_level.strip().lower()
    if level_token not in level_map:
        raise typer.BadParameter(
            f"Unknown max-level {max_level!r}; expected safe, moderate, dangerous, or critical",
            param_hint="--max-level",
        )
    manager = AuthManager(storage_path=storage)
    issued = manager.generate_key(
        name=name,
        permissions=parsed_permissions,
        max_tool_level=level_map[level_token],
        expires_days=expires_days,
    )
    payload = {
        "name": name,
        "key_id": issued["key_id"],
        "full_key": issued["full_key"],
        "permissions": [item.value for item in parsed_permissions],
        "max_tool_level": level_token,
        "expires_at": issued["expires_at"],
        "storage": str(manager.storage_path),
        "env": "AUTOREDTEAM_API_KEY",
    }
    _output(payload, output)


# ──────────────────────────── skills ────────────────────────────


@skills_app.command("catalog")
def skills_catalog(
    output: Optional[str] = typer.Option(None, "--output", "-o", help="输出文件路径"),
):
    """List pinned SKILL.md packs. Metadata only; no clone and no script execution."""
    from core.skills import SkillAdapterError, list_skill_packs

    _require_surface("skill_catalog")
    try:
        _output(list_skill_packs(), output)
    except SkillAdapterError as exc:
        raise typer.BadParameter(str(exc)) from exc


@skills_app.command("read")
def skills_read(
    path: str = typer.Option(..., "--path", "-p", help="本地 skill 模块、包根、或 SKILL.md"),
    pin_id: Optional[str] = typer.Option(None, "--pin-id", help="skill_catalog 中的 pin id"),
    reference: Optional[str] = typer.Option(None, "--reference", help="references/*.md 文件名"),
    output: Optional[str] = typer.Option(None, "--output", "-o", help="输出文件路径"),
):
    """Scan a local SKILL.md checkout, then print the body if it is not critical."""
    from core.skills import SkillAdapterError, read_skill

    _require_surface("skill_read")
    try:
        _output(read_skill(path, pin_id=pin_id, reference=reference), output)
    except (SkillAdapterError, FileNotFoundError) as exc:
        raise typer.BadParameter(str(exc)) from exc


# ──────────────────────────── engage ────────────────────────────


@engage_app.command("init")
def engage_init(
    target: str = typer.Argument(..., help="授权目标 URL 或主机"),
    profile: str = typer.Option("scan", "--profile", "-p", help="scan, active-lab, or full"),
    path: str = typer.Option(".autort/engage.yaml", "--path", help="Engagement YAML"),
    phases: str = typer.Option(
        "recon,detect,verify,export",
        "--phases",
        help="Comma-separated phases: recon,detect,nuclei,verify,export",
    ),
    classes: Optional[str] = typer.Option(None, "--classes", "-c", help="Detector classes"),
    hitl: str = typer.Option("off", "--hitl", help="off, approval, review_edit"),
    output: Optional[str] = typer.Option(None, "--output", "-o", help="输出文件路径"),
):
    """Write a local engagement file and print the next step. Does not contact the target."""
    from core.engage import EngagementError, init_engagement

    _require_surface("engage_init")
    kwargs: dict = {"profile": profile, "path": path, "phases": phases, "hitl": hitl}
    if classes:
        kwargs["classes"] = classes
    try:
        result = init_engagement(target, **kwargs)
    except (EngagementError, ValueError) as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(2) from exc
    _output(result, output)


@engage_app.command("status")
def engage_status_cmd(
    path: str = typer.Option(".autort/engage.yaml", "--path", help="Engagement YAML"),
    output: Optional[str] = typer.Option(None, "--output", "-o", help="输出文件路径"),
):
    """Show coverage denominator (examined / ruled_out / open) and the next step."""
    from core.engage import EngagementError, engagement_status

    _require_surface("engage_status")
    try:
        _output(engagement_status(path), output)
    except (EngagementError, OSError) as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(2) from exc


@engage_app.command("next")
def engage_next_cmd(
    path: str = typer.Option(".autort/engage.yaml", "--path", help="Engagement YAML"),
    output: Optional[str] = typer.Option(None, "--output", "-o", help="输出文件路径"),
):
    """Print the next gap-filling aggregator step without running it."""
    from core.engage import EngagementError, engagement_next

    _require_surface("engage_next")
    try:
        _output(engagement_next(path), output)
    except (EngagementError, OSError) as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(2) from exc


@engage_app.command("run")
def engage_run_cmd(
    path: str = typer.Option(".autort/engage.yaml", "--path", help="Engagement YAML"),
    dry_run: bool = typer.Option(
        False, "--dry-run", help="Plan steps without contacting the target"
    ),
    max_steps: Optional[int] = typer.Option(None, "--max-steps", help="Planner iteration cap"),
    ci: bool = typer.Option(False, "--ci", help="CI 模式: 循环未通过时返回非零退出码"),
    output: Optional[str] = typer.Option(None, "--output", "-o", help="输出文件路径"),
):
    """Run recon → detect → verify → export against the engagement target."""
    from core.capability_manifest import CapabilityManifestError
    from core.engage import EngagementError, run_engagement
    from core.security.target_scope import TargetScopeError

    try:
        result = run_engagement(path, dry_run=dry_run, max_steps=max_steps)
    except (EngagementError, CapabilityManifestError, TargetScopeError, OSError, ValueError) as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(2) from exc
    _output(result, output)
    if ci and not result.get("passed"):
        raise typer.Exit(2)


@engage_app.command("resume")
def engage_resume_cmd(
    path: str = typer.Option(".autort/engage.yaml", "--path", help="Engagement YAML"),
    output: Optional[str] = typer.Option(None, "--output", "-o", help="输出文件路径"),
):
    """Continue a saved engagement from .autort/state.json."""
    engage_run_cmd(path=path, dry_run=False, max_steps=None, ci=False, output=output)


@app.command("accuracy-lab")
def accuracy_lab_cmd(
    url: Optional[str] = typer.Option(
        None,
        "--url",
        help="Loopback lab base URL. Omit to start the embedded in-process lab.",
    ),
    output: Optional[str] = typer.Option(None, "--output", "-o", help="输出文件路径"),
    ci: bool = typer.Option(False, "--ci", help="CI 模式: 任一用例未通过时返回非零退出码"),
):
    """Run the loopback detector accuracy suite (headers, CORS, redirect, Juice mock)."""
    from core.detectors.accuracy_lab import run_local_accuracy_suite
    from core.detectors.loopback_lab import embedded_loopback_lab

    try:
        if url:
            report = run_local_accuracy_suite(url)
        else:
            with embedded_loopback_lab() as lab_url:
                report = run_local_accuracy_suite(lab_url)
    except ValueError as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(2) from exc
    _output(report, output)
    if ci and not report.get("passed"):
        raise typer.Exit(2)


@engage_app.command("confirmation-rate")
def engage_confirmation_rate_cmd(
    url: str = typer.Option(
        "http://127.0.0.1:3000", "--url", help="Authorized Juice Shop base URL"
    ),
    output: Optional[str] = typer.Option(None, "--output", "-o", help="输出文件路径"),
    ci: bool = typer.Option(
        False, "--ci", help="CI 模式: confirmation_rate 为 0 或空时返回非零退出码"
    ),
):
    """Juice Shop lab scorecard: known search SQLi vs a homepage XSS self-report."""
    from core.capability_manifest import CapabilityManifestError
    from core.engage.juiceshop import JuiceShopError, run_juice_shop_confirmation_rate
    from core.security.target_scope import TargetScopeError

    try:
        result = run_juice_shop_confirmation_rate(url)
    except (JuiceShopError, CapabilityManifestError, TargetScopeError, OSError, ValueError) as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(2) from exc
    _output(result, output)
    if ci and not result.get("passed"):
        raise typer.Exit(2)


# ──────────────────────────── helpers ────────────────────────────


def _ci_summary(findings, threshold: str):
    """CI 模式: 输出精简漏洞摘要到 stderr"""
    from core.reporting.sarif import SEVERITY_ORDER, severity_meets_threshold

    if not isinstance(findings, list):
        return

    counts: dict = {}
    exceeded = 0
    for f in findings:
        sev = str(f.get("severity", "unknown")).lower()
        counts[sev] = counts.get(sev, 0) + 1
        if severity_meets_threshold(sev, threshold):
            exceeded += 1

    # 按 severity 降序输出
    sorted_sevs = sorted(counts.keys(), key=lambda s: SEVERITY_ORDER.get(s, -1), reverse=True)
    parts = [f"{s}: {counts[s]}" for s in sorted_sevs]
    summary = " | ".join(parts) if parts else "none"

    typer.echo(f"[CI] Findings: {summary}", err=True)
    if exceeded > 0:
        typer.echo(
            f"[CI] {exceeded} finding(s) meet threshold ({threshold}), exit code 2",
            err=True,
        )
    else:
        typer.echo(f"[CI] No findings meet threshold ({threshold})", err=True)


def _run_state_from_dict(data: dict):
    """Rebuild AgentRunState from runtime or AI red-team result JSON."""
    from core.agent_runtime import agent_run_state_from_dict

    return agent_run_state_from_dict(data)


def _output(data, filepath: Optional[str]):
    """统一输出处理"""
    if isinstance(data, (dict, list)):
        text = json.dumps(data, indent=2, ensure_ascii=False, default=str)
    else:
        text = str(data)

    if filepath:
        path = Path(filepath)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        typer.echo(f"结果已保存到 {filepath}")
    else:
        try:
            typer.echo(text)
        except UnicodeEncodeError:
            sys.stdout.buffer.write(text.encode("utf-8", errors="replace") + b"\n")


def main():
    """CLI 入口点"""
    app()


if __name__ == "__main__":
    main()
