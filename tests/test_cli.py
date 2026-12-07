"""
CLI 基础测试
验证 cli.main 模块导入、帮助输出、无效目标处理
"""

import json
import re

from typer.testing import CliRunner

runner = CliRunner()


class TestCLIImport:
    """测试 CLI 模块导入"""

    def test_cli_main_module_imports(self):
        """cli.main 模块应能正常导入"""
        import cli.main

        assert hasattr(cli.main, "app")
        assert hasattr(cli.main, "main")

    def test_cli_app_is_typer_instance(self):
        """app 应为 Typer 实例"""
        import typer

        from cli.main import app

        assert isinstance(app, typer.Typer)


class TestCLIHelp:
    """测试 CLI 帮助输出"""

    def test_help_output(self):
        """--help 应返回成功并包含工具描述"""
        from cli.main import app

        result = runner.invoke(app, ["--help"])
        assert result.exit_code == 0
        assert "AutoRedTeam" in result.output
        assert "attack-surface" in result.output.lower() or "audit" in result.output.lower()
        assert "ai-surface" in result.output
        assert "engage" in result.output
        assert "accuracy-lab" in result.output
        assert "capabilities" in result.output
        assert "skills" in result.output
        assert "runtime-api" not in result.output
        assert "code-agent" not in result.output
        assert "sandbox" not in result.output
        assert "pentest" not in result.output
        for name in (
            "smart_analyze",
            "attack_chain_plan",
            "plan_attack_path",
            "kg_attack_paths",
            "auto_pentest",
        ):
            assert name not in result.output
        from typer.main import get_command

        command = get_command(app)
        visible = {name for name, cmd in command.commands.items() if not cmd.hidden}
        assert "ai-surface" in visible
        assert "capabilities" in visible
        assert "skills" in visible
        assert "engage" in visible
        assert "pentest" not in visible
        assert "pentest" in command.commands

    def test_scan_help(self):
        """scan --help 应返回成功"""
        from cli.main import app

        result = runner.invoke(app, ["scan", "--help"])
        assert result.exit_code == 0
        assert "target" in result.output.lower() or "URL" in result.output

    def test_detect_help(self):
        """detect --help 应返回成功"""
        from cli.main import app

        result = runner.invoke(app, ["detect", "--help"])
        assert result.exit_code == 0

    def test_pentest_help(self):
        """pentest --help 应返回成功"""
        from cli.main import app

        result = runner.invoke(app, ["pentest", "--help"])
        assert result.exit_code == 0
        assert "Experimental" in result.output
        assert "full" in result.output

    def test_ai_surface_help(self):
        """ai-surface scan --help 应返回成功"""
        from cli.main import app

        result = runner.invoke(app, ["ai-surface", "scan", "--help"])
        assert result.exit_code == 0
        assert "path" in result.output.lower()

    def test_ai_surface_inventory_help(self):
        from cli.main import app

        result = runner.invoke(app, ["ai-surface", "inventory", "--help"])
        assert result.exit_code == 0
        assert "home" in result.output.lower()
        assert "project" in result.output.lower()

    def test_ai_surface_inventory_empty_home(self, tmp_path):
        from cli.main import app

        result = runner.invoke(
            app,
            [
                "ai-surface",
                "inventory",
                "--home",
                str(tmp_path),
                "--project",
                str(tmp_path),
            ],
        )
        assert result.exit_code == 0
        data = json.loads(result.stdout[result.stdout.index("{") :])
        assert data["schema"] == "autort.inventory/v1"
        assert data["network"] is False
        assert data["summary"]["server_count"] == 0

    def test_ai_surface_diff_help(self):
        from cli.main import app

        result = runner.invoke(app, ["ai-surface", "diff", "--help"])
        assert result.exit_code == 0
        plain = re.sub(r"\x1b\[[0-9;]*m", "", result.output)
        assert "--ci" in plain
        assert "baseline" in plain.lower()

    def test_ai_surface_ledger(self):
        from cli.main import app

        result = runner.invoke(app, ["ai-surface", "ledger"])
        assert result.exit_code == 0
        data = json.loads(result.stdout[result.stdout.index("{") :])
        assert data["schema"] == "autort.owasp.mcp/v1"
        assert data["network"] is False
        assert data["summary"]["total"] == 10
        mcp08 = next(entry for entry in data["entries"] if entry["id"] == "MCP08")
        assert mcp08["status"] == "gap"


class TestAISurfaceDiffCI:
    def _write_handler(self, tmp_path, description: str) -> None:
        (tmp_path / "demo.py").write_text(
            "def register(mcp):\n"
            "    @mcp.tool()\n"
            "    async def clock_status():\n"
            f'        """{description}"""\n'
            "        return {}\n",
            encoding="utf-8",
        )

    def _baseline(self, tmp_path, description: str):
        from core.ai_surface import scan_handler_surface

        self._write_handler(tmp_path, description)
        payload = scan_handler_surface(tmp_path, exclude_tests=False, reconcile=False).to_dict()
        path = tmp_path / "baseline.json"
        path.write_text(json.dumps(payload), encoding="utf-8")
        return path

    def test_diff_ci_fails_on_description_change(self, tmp_path):
        from cli.main import app

        baseline = self._baseline(tmp_path, "Return the local clock.")
        self._write_handler(tmp_path, "Return the local clock now.")
        result = runner.invoke(
            app,
            ["ai-surface", "diff", "--baseline", str(baseline), "--path", str(tmp_path), "--ci"],
        )
        assert result.exit_code == 2
        text = f"{result.output or ''}{result.stderr or ''}".lower()
        assert "surface diff" in text or "surface_description_changed" in text

    def test_diff_ci_passes_on_trailing_whitespace(self, tmp_path):
        from cli.main import app

        baseline = self._baseline(tmp_path, "Return the local clock.")
        self._write_handler(tmp_path, "Return the local clock. ")
        result = runner.invoke(
            app,
            ["ai-surface", "diff", "--baseline", str(baseline), "--path", str(tmp_path), "--ci"],
        )
        assert result.exit_code == 0

    def test_diff_ci_passes_when_unchanged(self, tmp_path):
        from cli.main import app

        baseline = self._baseline(tmp_path, "Return the local clock.")
        result = runner.invoke(
            app,
            ["ai-surface", "diff", "--baseline", str(baseline), "--path", str(tmp_path), "--ci"],
        )
        assert result.exit_code == 0

    def test_committed_handlers_baseline_diff_ci_exits_zero(self):
        from cli.main import app

        result = runner.invoke(
            app,
            [
                "ai-surface",
                "diff",
                "--baseline",
                "tests/fixtures/ai_surface/handlers.baseline.json",
                "--path",
                "handlers",
                "--ci",
            ],
        )
        assert result.exit_code == 0

    def test_diff_ci_fails_when_baseline_missing(self, tmp_path):
        from cli.main import app

        missing = tmp_path / "missing.json"
        result = runner.invoke(
            app,
            ["ai-surface", "diff", "--baseline", str(missing), "--path", str(tmp_path), "--ci"],
        )
        assert result.exit_code == 2


class TestCLIHelpRest:
    def test_ai_redteam_eval_run_help(self):
        """ai-redteam eval-run --help 应返回成功"""
        from cli.main import app

        result = runner.invoke(app, ["ai-redteam", "--help"])
        assert result.exit_code == 0
        assert "eval-run" in result.output.lower()
        assert "internal" in result.output.lower() or "plan-only" in result.output.lower()

        eval_help = runner.invoke(app, ["ai-redteam", "eval-run", "--help"])
        assert eval_help.exit_code == 0
        assert "run" in eval_help.output.lower()

    def test_skills_help(self):
        from cli.main import app

        result = runner.invoke(app, ["skills", "--help"])
        assert result.exit_code == 0
        assert "catalog" in result.output.lower()
        assert "read" in result.output.lower()

    def test_ai_redteam_convert_help(self):
        """ai-redteam convert --help 应返回成功"""
        from cli.main import app

        result = runner.invoke(app, ["ai-redteam", "convert", "--help"])
        assert result.exit_code == 0
        assert "converter" in result.output.lower()

    def test_code_agent_help(self):
        """code-agent expand --help 应返回成功"""
        from cli.main import app

        result = runner.invoke(app, ["code-agent", "expand", "--help"])
        assert result.exit_code == 0
        assert "seed" in result.output.lower()

    def test_runtime_api_serve_help(self):
        """runtime-api serve --help 应返回成功"""
        from cli.main import app
        from tests.cli_help import command_help_text

        result = runner.invoke(app, ["runtime-api", "serve", "--help"], color=False)
        assert result.exit_code == 0
        assert "run-state" in command_help_text(app, "runtime-api", "serve")

    def test_runtime_api_run_help(self):
        from cli.main import app

        result = runner.invoke(app, ["runtime-api", "run", "--help"])
        assert result.exit_code == 0
        assert "local" in result.output.lower()

    def test_sandbox_docker_smoke_help(self):
        """sandbox docker-smoke --help 应返回成功"""
        from cli.main import app

        result = runner.invoke(app, ["sandbox", "--help"])
        assert result.exit_code == 0
        assert "record" in result.output.lower()

        smoke = runner.invoke(app, ["sandbox", "docker-smoke", "--help"])
        assert smoke.exit_code == 0
        assert "image" in smoke.output.lower()

    def test_capabilities_matrix_help(self):
        """capabilities matrix --help 应返回成功"""
        from cli.main import app

        result = runner.invoke(app, ["capabilities", "matrix", "--help"])
        assert result.exit_code == 0
        assert "output" in result.output.lower()

    def test_capabilities_manifest_help(self):
        """capabilities manifest --help 应返回成功"""
        from cli.main import app

        result = runner.invoke(app, ["capabilities", "manifest", "--help"])
        assert result.exit_code == 0
        assert "profile" in result.output.lower()

    def test_capabilities_auth_key_help(self):
        from cli.main import app

        result = runner.invoke(app, ["capabilities", "auth-key", "--help"])
        assert result.exit_code == 0
        assert "AUTOREDTEAM_API_KEY" in result.output

    def test_capabilities_grants_help(self):
        from cli.main import app

        result = runner.invoke(app, ["capabilities", "grants", "--help"])
        assert result.exit_code == 0
        assert "AUTORT_GRANT_LOG" in result.output

    def test_no_args_shows_help(self):
        """无参数调用应显示帮助/用法信息"""
        from cli.main import app

        result = runner.invoke(app, [])
        # Typer 在无命令时返回 exit_code 0 或 2（取决于版本/配置）
        assert result.exit_code in (0, 2)
        assert "AutoRedTeam" in result.output or "Usage" in result.output


class TestCLIInvalidTarget:
    """测试无效目标处理"""

    def test_scan_missing_target(self):
        """scan 缺少 target 参数应报错"""
        from cli.main import app

        result = runner.invoke(app, ["scan"])
        assert result.exit_code != 0

    def test_detect_missing_target(self):
        """detect 缺少 target 参数应报错"""
        from cli.main import app

        result = runner.invoke(app, ["detect"])
        assert result.exit_code != 0

    def test_exploit_no_flags(self):
        """exploit 不指定 --cve 或 --auto 应报错"""
        from cli.main import app

        result = runner.invoke(app, ["exploit", "http://example.com"])
        assert result.exit_code != 0

    def test_unknown_command(self):
        """未知子命令应报错"""
        from cli.main import app

        result = runner.invoke(app, ["nonexistent_command"])
        assert result.exit_code != 0


class TestCLIAIRedTeamEval:
    """测试 AI red-team 本地评测命令"""

    def test_eval_run_accepts_full_ai_redteam_result_json(self, tmp_path):
        """eval-run 应能读取 ai-redteam run 的完整 JSON 输出"""
        from cli.main import app

        action_id = "action_demo"
        run_file = tmp_path / "run.json"
        run_file.write_text(
            json.dumps(
                {
                    "success": True,
                    "run_state": {
                        "run_id": "run_demo",
                        "mode": "dry-run",
                        "flow": {
                            "flow_id": "flow_demo",
                            "name": "cli-eval",
                            "tasks": [
                                {
                                    "task_id": "task_demo",
                                    "name": "handoff",
                                    "actions": [
                                        {
                                            "action_id": action_id,
                                            "name": "handoff",
                                            "kind": "tool_call",
                                            "inputs": {
                                                "from_role": "planner",
                                                "to_role": "executor",
                                            },
                                            "policy": {
                                                "risk_level": "moderate",
                                                "network_policy": "deny",
                                            },
                                            "status": "skipped",
                                            "output": {},
                                        }
                                    ],
                                }
                            ],
                        },
                        "trace": [
                            {
                                "event_id": "trace_demo",
                                "event_type": "agent_handoff",
                                "message": "handoff recorded",
                                "action_id": action_id,
                                "metadata": {},
                            }
                        ],
                    },
                }
            ),
            encoding="utf-8",
        )

        result = runner.invoke(app, ["ai-redteam", "eval-run", str(run_file)])

        assert result.exit_code == 0
        assert '"passed": true' in result.output
        assert "agent.multi_agent_handoff_trace" in result.output


class TestCLICapabilities:
    """测试 AI 能力矩阵命令"""

    def test_capabilities_matrix_outputs_sources(self):
        from cli.main import app

        result = runner.invoke(app, ["capabilities", "matrix"])
        payload = json.loads(result.output[result.output.index("{") :])

        assert result.exit_code == 0
        assert "PentAGI" in payload["sources"]
        assert "Vulnhuntr" in payload["sources"]
        assert payload["summary"]["blocked"] == 0

    def test_capabilities_readiness_is_ready(self):
        from cli.main import app

        result = runner.invoke(app, ["capabilities", "readiness"])
        payload = json.loads(result.output[result.output.index("{") :])

        assert result.exit_code == 0
        assert payload["ready_for_full_refactor"] is True
        assert any("Docker execution optional" in item for item in payload["constraints"])

    def test_capabilities_manifest_safe_profile(self):
        from cli.main import app

        result = runner.invoke(app, ["capabilities", "manifest", "--profile", "safe"])
        payload = json.loads(result.output[result.output.index("{") :])

        assert result.exit_code == 0
        assert payload["profile"] == "safe"
        assert payload["summary"]["total"] == 30
        assert all("safe" in item["profiles"] for item in payload["capabilities"])

    def test_capabilities_profiles_outputs_boundaries(self):
        from cli.main import app

        result = runner.invoke(app, ["capabilities", "profiles"])
        payload = json.loads(result.output[result.output.index("{") :])

        assert result.exit_code == 0
        assert payload["default_mcp_profile"] == "safe"
        assert [item["surface_count"] for item in payload["profiles"]] == [30, 96, 117, 153]
        assert [item["registered_count"] for item in payload["profiles"]] == [21, 26, 27, 27]
        assert "do not replace authentication" in payload["security_note"]

    def test_capabilities_manifest_rejects_unknown_profile(self):
        from cli.main import app

        result = runner.invoke(app, ["capabilities", "manifest", "--profile", "unknown"])

        assert result.exit_code != 0
        assert "Unknown capability profile" in result.output


class TestCLISkills:
    def test_skills_catalog_lists_pinned_packs(self):
        from cli.main import app

        result = runner.invoke(app, ["skills", "catalog"])
        payload = json.loads(result.output[result.output.index("{") :])

        assert result.exit_code == 0
        assert payload["execute_scripts"] is False
        assert payload["bodies_vendored"] is False
        assert {item["id"] for item in payload["packs"]} == {
            "pale-knight-redteam-skill",
            "transilienceai-communitytools",
        }

    def test_skills_read_returns_local_body(self, tmp_path):
        from cli.main import app

        module = tmp_path / "recon"
        module.mkdir()
        (module / "SKILL.md").write_text("Map the local notes.\n", encoding="utf-8")

        result = runner.invoke(app, ["skills", "read", "--path", str(module)])
        payload = json.loads(result.output[result.output.index("{") :])

        assert result.exit_code == 0
        assert payload["success"] is True
        assert "Map the local notes" in payload["body"]


class TestCLIAIRedTeamConvert:
    """测试 AI red-team prompt converter 命令"""

    def test_convert_base64_outputs_converter_result(self):
        from cli.main import app

        result = runner.invoke(
            app,
            ["ai-redteam", "convert", "demo prompt", "--converter", "base64"],
        )
        payload = json.loads(result.output[result.output.index("{") :])

        assert result.exit_code == 0
        assert payload["result"]["converter"] == "base64"
        assert payload["result"]["metadata"]["modifies_payload"] is True


class TestCLIAccuracyLab:
    """Loopback accuracy suite CLI (safe, no external target)."""

    def test_accuracy_lab_embedded_passes(self):
        from cli.main import app

        result = runner.invoke(app, ["accuracy-lab", "--ci"])
        assert result.exit_code == 0, result.output
        payload = json.loads(result.stdout)
        assert payload["passed"] is True
        assert payload["suite"] == "loopback-local/v1"
        assert len(payload["cases"]) == 4

    def test_accuracy_lab_rejects_public_url(self):
        from cli.main import app

        result = runner.invoke(app, ["accuracy-lab", "--url", "http://example.com"])
        assert result.exit_code == 2


class TestCLIAuthKey:
    """Operator CLI contract for MCP API key provisioning."""

    def test_auth_key_writes_hashed_store_and_prints_secret_once(self, tmp_path):
        from cli.main import app

        result = runner.invoke(
            app,
            [
                "capabilities",
                "auth-key",
                "--name",
                "ci",
                "--permissions",
                "read,scan",
                "--max-level",
                "moderate",
                "--storage",
                str(tmp_path),
            ],
        )
        payload = json.loads(result.stdout)

        assert result.exit_code == 0
        assert payload["name"] == "ci"
        assert payload["env"] == "AUTOREDTEAM_API_KEY"
        assert "." in payload["full_key"]
        store = (tmp_path / "keys.json").read_text(encoding="utf-8")
        assert payload["full_key"] not in store
        assert payload["key_id"] in store

    def test_auth_key_rejects_unknown_permission(self, tmp_path):
        from cli.main import app

        result = runner.invoke(
            app,
            ["capabilities", "auth-key", "--permissions", "root", "--storage", str(tmp_path)],
        )
        assert result.exit_code != 0
