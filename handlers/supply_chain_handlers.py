"""
供应链安全工具处理器
包含: sbom_generate, dependency_audit, cicd_scan
"""

from typing import Any, Dict

from .error_handling import ErrorCategory, extract_file_path, handle_errors, validate_inputs
from .tooling import tool


def register_supply_chain_tools(mcp, counter, logger):
    """注册供应链安全工具

    Args:
        mcp: FastMCP实例
        counter: ToolCounter实例
        logger: Logger实例
    """

    @tool(mcp)
    @validate_inputs(project_path="path")
    @handle_errors(logger, category=ErrorCategory.SUPPLY_CHAIN, context_extractor=extract_file_path)
    async def sbom_generate(project_path: str, output_format: str = "cyclonedx") -> Dict[str, Any]:
        """生成SBOM - 生成软件物料清单

        支持格式: CycloneDX, SPDX

        Args:
            project_path: 项目路径
            output_format: 输出格式 (cyclonedx, spdx)

        Returns:
            SBOM数据
        """
        from core.supply_chain.sbom_generator import SBOMFormat, SBOMGenerator

        try:
            fmt = SBOMFormat(output_format.strip().lower())
        except ValueError:
            fmt = SBOMFormat.CYCLONEDX
        generator = SBOMGenerator(project_path)
        sbom = generator.generate(fmt)

        return {
            "success": True,
            "project": project_path,
            "format": fmt.value,
            "sbom": sbom,
        }

    @tool(mcp)
    @validate_inputs(project_path="path")
    @handle_errors(logger, category=ErrorCategory.SUPPLY_CHAIN, context_extractor=extract_file_path)
    async def dependency_audit(project_path: str) -> Dict[str, Any]:
        """依赖审计 - 检查项目依赖的已知漏洞

        支持: npm, pip, maven, go.mod

        Args:
            project_path: 项目路径

        Returns:
            依赖漏洞报告
        """
        from core.supply_chain.dependency_scanner import DependencyScanner

        scanner = DependencyScanner()
        results = scanner.scan_project(project_path)
        vulns = results.get("vulnerabilities", []) if isinstance(results, dict) else []

        return {
            "success": True,
            "project": project_path,
            "vulnerabilities": vulns if isinstance(vulns, list) else [vulns],
            "total": len(vulns) if isinstance(vulns, list) else 1,
        }

    @tool(mcp)
    @validate_inputs(config_path="path")
    @handle_errors(logger, category=ErrorCategory.SUPPLY_CHAIN, context_extractor=extract_file_path)
    async def cicd_scan(config_path: str) -> Dict[str, Any]:
        """CI/CD配置扫描 - 检测CI/CD配置安全问题

        支持: GitHub Actions, GitLab CI, Jenkins

        Args:
            config_path: CI/CD配置文件路径

        Returns:
            安全发现
        """
        from pathlib import Path

        from core.supply_chain.cicd_security import scan_cicd

        path = Path(config_path)
        project = str(path.parent if path.is_file() else path)
        report = scan_cicd(project)
        findings = report.get("findings", []) if isinstance(report, dict) else []

        return {
            "success": True,
            "config": config_path,
            "findings": findings if isinstance(findings, list) else [findings],
            "total": len(findings) if isinstance(findings, list) else 1,
        }

    counter.add("supply_chain", 3)
    logger.info("[Supply Chain] 已注册 3 个供应链安全工具")
