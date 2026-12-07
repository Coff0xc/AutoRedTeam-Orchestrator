#!/usr/bin/env python3
"""
Handlers 模块初始化单元测试
测试 handlers/__init__.py 中的注册入口和异常处理
"""

import sys
from contextlib import ExitStack
from unittest.mock import MagicMock, patch


class TestHandlersInit:
    """测试 handlers 模块初始化"""

    def test_all_exports(self):
        """测试 __all__ 导出列表"""
        from handlers import __all__

        expected_exports = [
            "register_recon_tools",
            "register_detector_tools",
            "register_evidence_tools",
            "register_cve_tools",
            "register_api_security_tools",
            "register_cloud_security_tools",
            "register_supply_chain_tools",
            "register_redteam_tools",
            "register_orchestration_tools",
            "register_lateral_tools",
            "register_persistence_tools",
            "register_ad_tools",
            "register_session_tools",
            "register_report_tools",
            "register_ai_tools",
            "register_misc_tools",
            "register_external_tools",
            "register_parallel_tools",
            "register_knowledge_tools",
            "register_mcts_tools",
            "register_prompt_handlers",
            "register_resource_handlers",
        ]

        assert len(__all__) == len(expected_exports)
        for export in expected_exports:
            assert export in __all__

    def test_import_register_functions(self):
        """测试导入所有注册函数"""
        from handlers import (
            register_ad_tools,
            register_ai_tools,
            register_api_security_tools,
            register_cloud_security_tools,
            register_cve_tools,
            register_detector_tools,
            register_external_tools,
            register_lateral_tools,
            register_misc_tools,
            register_orchestration_tools,
            register_persistence_tools,
            register_recon_tools,
            register_redteam_tools,
            register_report_tools,
            register_session_tools,
            register_supply_chain_tools,
        )

        # 验证所有函数都是可调用的
        assert callable(register_recon_tools)
        assert callable(register_detector_tools)
        assert callable(register_cve_tools)
        assert callable(register_api_security_tools)
        assert callable(register_cloud_security_tools)
        assert callable(register_supply_chain_tools)
        assert callable(register_redteam_tools)
        assert callable(register_orchestration_tools)
        assert callable(register_lateral_tools)
        assert callable(register_persistence_tools)
        assert callable(register_ad_tools)
        assert callable(register_session_tools)
        assert callable(register_report_tools)
        assert callable(register_ai_tools)
        assert callable(register_misc_tools)
        assert callable(register_external_tools)


# 这些模块的 surface 全部高于 safe，默认档案不应导入它们。
_POST_EXPLOIT_MODULES = (
    "handlers.redteam_handlers",
    "handlers.lateral_handlers",
    "handlers.persistence_handlers",
    "handlers.ad_handlers",
    "handlers.knowledge_handlers",
    "handlers.mcts_handlers",
    "handlers.orchestration_handlers",
)


def test_registered_description_comes_from_manifest():
    from core.capability_manifest import get_capability
    from handlers import _ProfiledMCP

    captured: dict[str, str] = {}
    mcp = MagicMock()

    def tool(*_args, **kwargs):
        def apply(func):
            captured["doc"] = func.__doc__ or ""
            captured["description"] = kwargs.get("description", "")
            return func

        return apply

    mcp.tool.side_effect = tool
    profiled = _ProfiledMCP(mcp, MagicMock(), "safe", "ai")

    @profiled.tool()
    async def ai_surface_scan_handlers(path: str = "handlers"):
        """original handler text that must stay out of the model-facing description"""
        return {}

    expected = get_capability("tool", "ai_surface_scan_handlers").public_description()
    assert captured["description"] == expected
    assert captured["doc"] == expected
    assert "original handler text" not in captured["description"]
    assert "does not authorize" in captured["description"]


def test_safe_profile_does_not_import_higher_profile_modules():
    import handlers
    from handlers import register_all_handlers

    for module_name in _POST_EXPLOIT_MODULES:
        sys.modules.pop(module_name, None)
    for register_name, module_name in handlers._REGISTER_LOADERS.items():
        if f"handlers.{module_name}" in _POST_EXPLOIT_MODULES:
            handlers.__dict__.pop(register_name, None)

    register_all_handlers(MagicMock(), MagicMock(), MagicMock(), profile="safe")

    for module_name in _POST_EXPLOIT_MODULES:
        assert module_name not in sys.modules


_MIXED_PROFILE_ENGINES = (
    "core.cve.auto_exploit",
    "core.cve.ai_poc_generator",
    "core.exploit",
    "core.exploit.engine",
    "core.attack_chain",
    "core.payload",
    "core.redteam",
    "core.lateral",
    "core.persistence",
    "core.post_exploit",
    "core.detectors.payloads",
    "core.agent_runtime.loop",
    "core.agent_runtime.sandbox",
    "core.agent_runtime.api",
    "core.agent_runtime.benchmark",
)


def _forget_loaded(name: str) -> None:
    """Drop a module from the import cache and from its parent package.

    Python 3.10 resolves ``patch("pkg.mod.attr")`` through the parent attribute.
    If that attribute still points at a module removed from ``sys.modules``, the
    patch lands on the stale module and a later ``from pkg.mod import attr``
    loads a fresh, unpatched copy.
    """
    sys.modules.pop(name, None)
    parent_name, _, child = name.rpartition(".")
    parent = sys.modules.get(parent_name)
    # Membership on __dict__ avoids a lazy package __getattr__ that would reload it.
    if parent is not None and child and child in getattr(parent, "__dict__", {}):
        delattr(parent, child)


def _drop_modules(names: tuple[str, ...]) -> None:
    for name in names:
        _forget_loaded(name)
    for loaded in list(sys.modules):
        if any(loaded.startswith(name + ".") for name in names):
            _forget_loaded(loaded)


def test_safe_profile_does_not_import_mixed_profile_engines():
    from handlers import register_all_handlers

    _drop_modules(_MIXED_PROFILE_ENGINES)
    register_all_handlers(MagicMock(), MagicMock(), MagicMock(), profile="safe")

    for module_name in _MIXED_PROFILE_ENGINES:
        assert module_name not in sys.modules, module_name


def test_safe_cve_search_import_does_not_load_auto_exploit():
    _drop_modules(
        (
            "core.cve",
            "core.cve.auto_exploit",
            "core.cve.ai_poc_generator",
            "core.cve.update_manager",
            "core.exploit",
        )
    )
    from core.cve.update_manager import CVEUpdateManager

    assert CVEUpdateManager is not None
    assert "core.cve.auto_exploit" not in sys.modules
    assert "core.cve.ai_poc_generator" not in sys.modules
    assert "core.exploit" not in sys.modules


def test_safe_cve_package_export_does_not_load_auto_exploit():
    _drop_modules(
        ("core.cve", "core.cve.auto_exploit", "core.cve.ai_poc_generator", "core.cve.models")
    )
    from core.cve import CVEEntry, Severity

    assert CVEEntry is not None
    assert Severity is not None
    assert "core.cve.auto_exploit" not in sys.modules
    assert "core.cve.ai_poc_generator" not in sys.modules


def test_safe_profile_skips_mixed_profile_exploit_tool_definitions():
    from handlers.ai_handlers import register_ai_tools
    from handlers.cve_handlers import register_cve_tools

    registered: dict[str, object] = {}

    def capture_tool(*_args, **_kwargs):
        def decorator(func):
            registered[func.__name__] = func
            return func

        return decorator

    mcp = MagicMock()
    mcp.capability_profile = "safe"
    mcp.tool = capture_tool

    register_cve_tools(mcp, MagicMock(), MagicMock())
    register_ai_tools(mcp, MagicMock(), MagicMock())

    assert "cve_search" in registered
    assert "poc_list" in registered
    assert "cve_auto_exploit" not in registered
    assert "poc_execute" not in registered
    assert "cve_generate_poc" not in registered
    assert "skill_catalog" in registered
    assert "engage_init" in registered
    assert "engage_run" not in registered
    assert "attack_chain_plan" not in registered
    assert "smart_payload" not in registered
    assert "smart_analyze" not in registered


def _capture_mixed_surfaces(
    profile: str,
) -> tuple[dict[str, object], dict[str, object], dict[str, object]]:
    from handlers.misc_handlers import register_misc_tools
    from handlers.prompt_handlers import register_prompt_handlers
    from handlers.report_handlers import register_report_tools
    from handlers.resource_handlers import register_resource_handlers

    tools: dict[str, object] = {}
    prompts: dict[str, object] = {}
    resources: dict[str, object] = {}

    def capture_tool(*_args, **_kwargs):
        def decorator(func):
            tools[func.__name__] = func
            return func

        return decorator

    def capture_prompt(*_args, **kwargs):
        def decorator(func):
            prompts[kwargs.get("name") or func.__name__] = func
            return func

        return decorator

    def capture_resource(*_args, **kwargs):
        def decorator(func):
            resources[kwargs.get("name") or func.__name__] = func
            return func

        return decorator

    mcp = MagicMock()
    mcp.capability_profile = profile
    mcp.tool = capture_tool
    mcp.prompt = capture_prompt
    mcp.resource = capture_resource
    counter = MagicMock()
    logger = MagicMock()
    register_misc_tools(mcp, counter, logger)
    register_prompt_handlers(mcp, counter, logger)
    register_report_tools(mcp, counter, logger)
    register_resource_handlers(mcp, counter, logger)
    return tools, prompts, resources


def test_safe_profile_skips_remaining_mixed_profile_surface_definitions():
    tools, prompts, resources = _capture_mixed_surfaces("safe")

    assert "health_check" in tools
    assert "tool_enable" in tools
    assert "js_analyze" not in tools
    assert "export_findings" in tools
    assert "generate_report" not in tools
    assert "analyze_findings" in prompts
    assert "write_report" in prompts
    assert "explain_vulnerability" in prompts
    assert "plan_pentest" not in prompts
    assert "plan_attack_chain" not in prompts
    assert "suggest_next_phase" not in prompts
    assert "registered_tools" in resources
    assert "security_config" in resources
    assert "active_sessions" not in resources
    assert "payload_library" not in resources


def test_scan_profile_defines_scan_mixed_surfaces_not_active_lab():
    tools, prompts, resources = _capture_mixed_surfaces("scan")

    assert "js_analyze" in tools
    assert "generate_report" in tools
    assert "active_sessions" in resources
    assert "plan_pentest" not in prompts
    assert "plan_attack_chain" not in prompts
    assert "suggest_next_phase" not in prompts
    assert "payload_library" not in resources


_MIXED_PROFILE_SAFE_DEFERRED = (
    "handlers.ai_scan_handlers",
    "handlers.ai_attack_handlers",
    "handlers.cve_exploit_handlers",
    "handlers.misc_scan_handlers",
    "handlers.prompt_lab_handlers",
    "handlers.report_scan_handlers",
    "handlers.resource_scan_handlers",
    "handlers.resource_lab_handlers",
)

_SCAN_HANDLER_MODULES = (
    "handlers.ai_scan_handlers",
    "handlers.misc_scan_handlers",
    "handlers.report_scan_handlers",
    "handlers.resource_scan_handlers",
)

_LAB_HANDLER_MODULES = (
    "handlers.ai_attack_handlers",
    "handlers.cve_exploit_handlers",
    "handlers.prompt_lab_handlers",
    "handlers.resource_lab_handlers",
)


def test_safe_profile_does_not_import_mixed_profile_handler_modules():
    from handlers import register_all_handlers

    _drop_modules(_MIXED_PROFILE_SAFE_DEFERRED)
    register_all_handlers(MagicMock(), MagicMock(), MagicMock(), profile="safe")

    for module_name in _MIXED_PROFILE_SAFE_DEFERRED:
        assert module_name not in sys.modules, module_name


def test_scan_profile_imports_scan_handler_modules_not_lab():
    from handlers import register_all_handlers

    _drop_modules(_MIXED_PROFILE_SAFE_DEFERRED)
    register_all_handlers(MagicMock(), MagicMock(), MagicMock(), profile="scan")

    for module_name in _SCAN_HANDLER_MODULES:
        assert module_name in sys.modules, module_name
    for module_name in _LAB_HANDLER_MODULES:
        assert module_name not in sys.modules, module_name


class TestRegisterAllHandlers:
    """测试 register_all_handlers 函数"""

    def test_register_all_handlers_success(self):
        """测试成功注册所有处理器"""
        from handlers import register_all_handlers

        mock_mcp = MagicMock()
        mock_counter = MagicMock()
        mock_logger = MagicMock()

        # 执行注册
        register_all_handlers(mock_mcp, mock_counter, mock_logger)

        # 验证没有警告日志
        warning_calls = [call for call in mock_logger.warning.call_args_list]
        assert len(warning_calls) == 0

    def test_register_all_handlers_with_import_error(self):
        """测试处理 ImportError 异常"""
        from handlers import register_all_handlers

        mock_mcp = MagicMock()
        mock_counter = MagicMock()
        mock_logger = MagicMock()

        # 模拟某个注册函数抛出 ImportError
        with patch("handlers.register_recon_tools", side_effect=ImportError("Module not found")):
            register_all_handlers(mock_mcp, mock_counter, mock_logger)

            # 验证记录了警告日志
            mock_logger.warning.assert_called()
            warning_message = str(mock_logger.warning.call_args_list[0])
            assert "侦察工具" in warning_message
            assert "模块导入错误" in warning_message

    def test_register_all_handlers_with_attribute_error(self):
        """测试处理 AttributeError 异常"""
        from handlers import register_all_handlers

        mock_mcp = MagicMock()
        mock_counter = MagicMock()
        mock_logger = MagicMock()

        # 模拟某个注册函数抛出 AttributeError
        with patch(
            "handlers.register_detector_tools", side_effect=AttributeError("Function not found")
        ):
            register_all_handlers(mock_mcp, mock_counter, mock_logger)

            # 验证记录了警告日志
            mock_logger.warning.assert_called()
            warning_message = str(mock_logger.warning.call_args_list[0])
            assert "漏洞检测工具" in warning_message
            assert "属性错误" in warning_message

    def test_register_all_handlers_with_type_error(self):
        """测试处理 TypeError 异常"""
        from handlers import register_all_handlers

        mock_mcp = MagicMock()
        mock_counter = MagicMock()
        mock_logger = MagicMock()

        # 模拟某个注册函数抛出 TypeError
        with patch("handlers.register_cve_tools", side_effect=TypeError("Invalid argument type")):
            register_all_handlers(mock_mcp, mock_counter, mock_logger)

            # 验证记录了警告日志
            mock_logger.warning.assert_called()
            warning_message = str(mock_logger.warning.call_args_list[0])
            assert "CVE工具" in warning_message
            assert "类型错误" in warning_message

    def test_register_all_handlers_with_generic_exception(self):
        """测试处理通用异常"""
        from handlers import register_all_handlers

        mock_mcp = MagicMock()
        mock_counter = MagicMock()
        mock_logger = MagicMock()

        # 模拟某个注册函数抛出通用异常
        with patch(
            "handlers.register_api_security_tools", side_effect=RuntimeError("Unexpected error")
        ):
            register_all_handlers(mock_mcp, mock_counter, mock_logger)

            # 验证记录了警告日志
            mock_logger.warning.assert_called()
            warning_message = str(mock_logger.warning.call_args_list[0])
            assert "API安全工具" in warning_message
            assert "未预期错误" in warning_message
            assert "RuntimeError" in warning_message

    def test_register_all_handlers_multiple_failures(self):
        """测试多个处理器注册失败"""
        from handlers import register_all_handlers

        mock_mcp = MagicMock()
        mock_counter = MagicMock()
        mock_logger = MagicMock()

        # 模拟多个注册函数失败
        with patch("handlers.register_recon_tools", side_effect=ImportError("Recon module error")):
            with patch(
                "handlers.register_detector_tools",
                side_effect=AttributeError("Detector attr error"),
            ):
                with patch(
                    "handlers.register_redteam_tools", side_effect=TypeError("RedTeam type error")
                ):
                    register_all_handlers(mock_mcp, mock_counter, mock_logger)

                    # 验证记录了多个警告
                    assert mock_logger.warning.call_count >= 3

    def test_register_all_handlers_partial_success(self):
        """测试部分处理器注册成功"""
        from handlers import register_all_handlers

        mock_mcp = MagicMock()
        mock_counter = MagicMock()
        mock_logger = MagicMock()

        # 模拟部分注册函数失败
        with patch("handlers.register_recon_tools", side_effect=ImportError("Error")):
            with patch("handlers.register_detector_tools"):  # 成功
                with patch("handlers.register_cve_tools"):  # 成功
                    register_all_handlers(mock_mcp, mock_counter, mock_logger)

                    # 验证只有失败的记录了警告
                    assert mock_logger.warning.call_count >= 1

    def test_register_all_handlers_order(self):
        """测试处理器注册顺序"""
        from handlers import register_all_handlers

        mock_mcp = MagicMock()
        mock_counter = MagicMock()
        mock_logger = MagicMock()

        call_order = []

        def track_recon(*args):
            call_order.append("recon")

        def track_detector(*args):
            call_order.append("detector")

        def track_cve(*args):
            call_order.append("cve")

        with patch("handlers.register_recon_tools", side_effect=track_recon):
            with patch("handlers.register_detector_tools", side_effect=track_detector):
                with patch("handlers.register_cve_tools", side_effect=track_cve):
                    register_all_handlers(mock_mcp, mock_counter, mock_logger)

                    # 验证注册顺序
                    assert call_order[0] == "recon"
                    assert call_order[1] == "detector"
                    assert call_order[2] == "cve"

    def test_register_all_handlers_continues_after_error(self):
        """测试某个处理器失败后继续注册其他处理器"""
        from handlers import register_all_handlers

        mock_mcp = MagicMock()
        mock_counter = MagicMock()
        mock_logger = MagicMock()

        call_order = []

        def track_recon(*args):
            call_order.append("recon")
            raise ImportError("Recon error")

        def track_detector(*args):
            call_order.append("detector")

        def track_cve(*args):
            call_order.append("cve")

        with patch("handlers.register_recon_tools", side_effect=track_recon):
            with patch("handlers.register_detector_tools", side_effect=track_detector):
                with patch("handlers.register_cve_tools", side_effect=track_cve):
                    register_all_handlers(mock_mcp, mock_counter, mock_logger)

                    # 验证即使 recon 失败，detector 和 cve 仍然被调用
                    assert "recon" in call_order
                    assert "detector" in call_order
                    assert "cve" in call_order


class TestHandlersIntegration:
    """测试 handlers 模块集成"""

    def test_all_handlers_registered(self):
        """测试所有处理器都能被注册"""
        from handlers import register_all_handlers

        mock_mcp = MagicMock()
        mock_counter = MagicMock()
        mock_logger = MagicMock()

        # 记录所有注册调用
        registered_handlers = []

        def mock_register_func(name):
            def register(*args):
                registered_handlers.append(name)

            return register

        all_handlers = [
            "register_recon_tools",
            "register_detector_tools",
            "register_evidence_tools",
            "register_cve_tools",
            "register_api_security_tools",
            "register_cloud_security_tools",
            "register_supply_chain_tools",
            "register_redteam_tools",
            "register_orchestration_tools",
            "register_lateral_tools",
            "register_persistence_tools",
            "register_ad_tools",
            "register_session_tools",
            "register_report_tools",
            "register_ai_tools",
            "register_misc_tools",
            "register_external_tools",
            "register_parallel_tools",
            "register_knowledge_tools",
            "register_mcts_tools",
            "register_prompt_handlers",
            "register_resource_handlers",
        ]
        with ExitStack() as stack:
            for h in all_handlers:
                name = h.replace("register_", "").replace("_tools", "").replace("_handlers", "")
                stack.enter_context(patch(f"handlers.{h}", side_effect=mock_register_func(name)))
            register_all_handlers(mock_mcp, mock_counter, mock_logger)

        # 验证所有处理器都被注册
        assert len(registered_handlers) == 22
        assert "recon" in registered_handlers
        assert "detector" in registered_handlers
        assert "redteam" in registered_handlers

    def test_handlers_with_real_mcp_mock(self):
        """测试使用真实的 MCP mock 对象"""
        from handlers import register_all_handlers

        # 创建更真实的 MCP mock
        mock_mcp = MagicMock()
        mock_mcp.tool = MagicMock(return_value=lambda f: f)

        mock_counter = MagicMock()
        mock_logger = MagicMock()

        # 执行注册
        register_all_handlers(mock_mcp, mock_counter, mock_logger)

        # 验证 MCP mock 被使用且没有错误日志
        assert mock_mcp is not None, "MCP mock should be initialized"
        assert mock_logger.error.call_count == 0, "No errors should be logged during registration"


class TestHandlersErrorMessages:
    """测试错误消息格式"""

    def test_import_error_message_format(self):
        """测试 ImportError 消息格式"""
        from handlers import register_all_handlers

        mock_mcp = MagicMock()
        mock_counter = MagicMock()
        mock_logger = MagicMock()

        with patch(
            "handlers.register_recon_tools", side_effect=ImportError("specific module error")
        ):
            register_all_handlers(mock_mcp, mock_counter, mock_logger)

            # 获取警告消息（lazy format 需格式化）
            args = mock_logger.warning.call_args_list[0][0]
            warning_call = args[0] % args[1:] if len(args) > 1 else args[0]
            assert "侦察工具注册失败" in warning_call
            assert "模块导入错误" in warning_call
            assert "specific module error" in warning_call

    def test_attribute_error_message_format(self):
        """测试 AttributeError 消息格式"""
        from handlers import register_all_handlers

        mock_mcp = MagicMock()
        mock_counter = MagicMock()
        mock_logger = MagicMock()

        with patch(
            "handlers.register_detector_tools", side_effect=AttributeError("missing attribute")
        ):
            register_all_handlers(mock_mcp, mock_counter, mock_logger)

            args = mock_logger.warning.call_args_list[0][0]
            warning_call = args[0] % args[1:] if len(args) > 1 else args[0]
            assert "漏洞检测工具注册失败" in warning_call
            assert "属性错误" in warning_call
            assert "missing attribute" in warning_call

    def test_type_error_message_format(self):
        """测试 TypeError 消息格式"""
        from handlers import register_all_handlers

        mock_mcp = MagicMock()
        mock_counter = MagicMock()
        mock_logger = MagicMock()

        with patch("handlers.register_cve_tools", side_effect=TypeError("wrong type")):
            register_all_handlers(mock_mcp, mock_counter, mock_logger)

            args = mock_logger.warning.call_args_list[0][0]
            warning_call = args[0] % args[1:] if len(args) > 1 else args[0]
            assert "CVE工具注册失败" in warning_call
            assert "类型错误" in warning_call
            assert "wrong type" in warning_call

    def test_generic_error_message_format(self):
        """测试通用错误消息格式"""
        from handlers import register_all_handlers

        mock_mcp = MagicMock()
        mock_counter = MagicMock()
        mock_logger = MagicMock()

        with patch("handlers.register_api_security_tools", side_effect=ValueError("custom error")):
            register_all_handlers(mock_mcp, mock_counter, mock_logger)

            args = mock_logger.warning.call_args_list[0][0]
            warning_call = args[0] % args[1:] if len(args) > 1 else args[0]
            assert "注册失败" in warning_call
            assert "未预期错误" in warning_call
            assert "ValueError" in warning_call
            assert "custom error" in warning_call

    def test_missing_wheel_engine_fails_at_registration(self):
        """缺实验引擎包时在注册层失败，而不是留到调用时 ImportError。"""
        import importlib.util

        import pytest

        from core.capability_manifest import CapabilityManifestError
        from handlers import register_all_handlers

        real = importlib.util.find_spec

        def fake(name, package=None):
            if name == "core.exploit":
                return None
            return real(name, package)

        with patch("importlib.util.find_spec", side_effect=fake):
            with pytest.raises(CapabilityManifestError, match="core.exploit"):
                register_all_handlers(MagicMock(), MagicMock(), MagicMock(), profile="active-lab")

    def test_safe_profile_does_not_require_excluded_engines(self):
        import importlib.util

        from handlers import register_all_handlers

        real = importlib.util.find_spec

        def fake(name, package=None):
            if name == "core.exploit":
                return None
            return real(name, package)

        with patch("importlib.util.find_spec", side_effect=fake):
            register_all_handlers(MagicMock(), MagicMock(), MagicMock(), profile="safe")
