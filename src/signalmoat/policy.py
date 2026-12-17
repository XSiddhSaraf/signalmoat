"""Per-agent access rules: first matching rule wins, default is allow."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Optional

from .config import Rule
from .identity import AgentIdentity
from .ja4 import JA4
from .ja4 import matches as ja4_matches
from .paths import path_matches


@dataclass(frozen=True)
class Decision:
    action: str  # allow | monitor | block
    rule: Optional[Rule] = None


ALLOW_DEFAULT = Decision("allow")


NetworkMatcher = Callable[[list[str]], bool]


def evaluate(
    rules: list[Rule],
    identity: AgentIdentity,
    method: str,
    path: str,
    ja4: Optional[JA4] = None,
    networks: Optional[NetworkMatcher] = None,
) -> Decision:
    """``path`` must be canonical (see :func:`signalmoat.paths.normalize_match_path`).

    ``networks`` tells whether the client is in a list of network selectors; without it,
    rules that name networks never match.
    """
    method = method.upper()
    for rule in rules:
        if "*" not in rule.methods and method not in rule.methods:
            continue
        if not path_matches(path, rule.paths):
            continue
        if not any(identity.matches(sel) for sel in rule.agents):
            continue
        if not ja4_matches(ja4, rule.ja4):
            continue
        if rule.networks != ["*"] and (networks is None or not networks(rule.networks)):
            continue
        return Decision(rule.action, rule)
    return ALLOW_DEFAULT
