"""Start the MCP tool server as a subprocess and expose its tools to LangChain."""
import os
import sys
from contextlib import asynccontextmanager

from langchain_mcp_adapters.client import MultiServerMCPClient
from langchain_mcp_adapters.tools import load_mcp_tools


@asynccontextmanager
async def mcp_tools(server_args: list[str]):
    """Yield {tool name: LangChain tool}, backed by one long-lived MCP stdio session."""
    env = {"PATH": os.environ.get("PATH", ""), "PYTHONIOENCODING": "utf-8"}
    for key in ("SYSTEMROOT", "TEMP", "TMP", "HOME", "USERPROFILE", "GITHUB_TOKEN"):
        if key in os.environ:
            env[key] = os.environ[key]
    client = MultiServerMCPClient({
        "review": {"transport": "stdio", "command": sys.executable,
                   "args": ["-m", "prreview.mcp_server", *server_args], "env": env},
    })
    async with client.session("review") as session:
        tools = await load_mcp_tools(session)
        yield {t.name: t for t in tools}
