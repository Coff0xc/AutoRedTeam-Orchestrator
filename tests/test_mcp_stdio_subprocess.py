"""Spawn the real stdio MCP server and match resident surfaces (safe profile).

Default PR CI still uses the in-process client in ``test_mcp_protocol.py``.
This test is ``integration`` so it stays out of the fast matrix unless opted in.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest
from mcp import Client
from mcp.client.stdio import StdioServerParameters

from _version import __version__
from core.capability_manifest import PROFILE_ORDER, get_capability
from tests.test_mcp_protocol import _CATALOG_CANARIES, _resident

PROJECT_ROOT = Path(__file__).resolve().parent.parent
SERVER_SCRIPT = PROJECT_ROOT / "mcp_stdio_server.py"

pytestmark = [pytest.mark.integration, pytest.mark.asyncio]


def _stdio_env(profile: str) -> dict[str, str]:
    env = dict(os.environ)
    env["AUTORT_CAPABILITY_PROFILE"] = profile
    env["AUTOREDTEAM_AUTH_MODE"] = "disabled"
    return env


def _server_params(profile: str) -> StdioServerParameters:
    return StdioServerParameters(
        command=sys.executable,
        args=[str(SERVER_SCRIPT), "--stdio"],
        env=_stdio_env(profile),
        cwd=str(PROJECT_ROOT),
    )


@pytest.mark.parametrize("profile", PROFILE_ORDER)
async def test_stdio_subprocess_lists_resident_surfaces(profile: str):
    if not SERVER_SCRIPT.is_file():
        pytest.skip("mcp_stdio_server.py missing")
    params = _server_params(profile)
    async with Client(params) as client:
        info = client.server_info
        assert info is not None
        assert info.name == "AutoRedTeam"
        assert info.version == __version__

        listed_tools = await client.list_tools()
        listed_prompts = await client.list_prompts()
        listed_resources = await client.list_resources()
        listed_templates = await client.list_resource_templates()

    assert listed_tools.next_cursor is None
    actual = {("tool", item.name) for item in listed_tools.tools}
    actual.update(("prompt", item.name) for item in listed_prompts.prompts)
    actual.update(("resource", item.name) for item in listed_resources.resources)
    actual.update(("resource", item.name) for item in listed_templates.resource_templates)
    expected = _resident(profile)
    assert actual == expected

    listed = {("tool", item.name): item.description for item in listed_tools.tools}
    listed.update({("prompt", item.name): item.description for item in listed_prompts.prompts})
    listed.update(
        {("resource", item.name): item.description for item in listed_resources.resources}
    )
    listed.update(
        {("resource", item.name): item.description for item in listed_templates.resource_templates}
    )
    for kind, name in expected:
        assert listed[(kind, name)] == get_capability(kind, name).public_description()

    listed_names = {name for _kind, name in actual}
    for canary in _CATALOG_CANARIES:
        assert canary not in listed_names
