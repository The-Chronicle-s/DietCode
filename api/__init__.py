"""Thin HTTP API adapter package for Ghost Paper."""

from .server import GhostPaperAPIRuntime, start_api_server

__all__ = ["GhostPaperAPIRuntime", "start_api_server"]
