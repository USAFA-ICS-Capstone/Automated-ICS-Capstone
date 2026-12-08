"""Records of what was observed during a run: tool calls."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field


class ToolCallRecord(BaseModel):
    """One MCP or function tool call, as stored in SQLite and counted in metrics.

    ``phase`` tells who made the call:
      * ``collector`` - the application itself (inventory), deterministic;
      * ``agent``     - the LLM decided to call it.
    """

    timestamp: datetime
    phase: str
    server: str  # MCP server name, or "local" for function tools
    tool: str
    arguments: dict[str, Any] = Field(default_factory=dict)
    status: str  # ok / error / blocked / budget_exhausted
    duration_ms: int = 0
    result_chars: int = 0
    error: str | None = None
