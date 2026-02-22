"""AST node definitions for intent language."""
from __future__ import annotations
from dataclasses import dataclass, field
from typing import Any


@dataclass
class ASTNode:
    """Base AST node."""
    line: int = 0
    col: int = 0


@dataclass
class Value(ASTNode):
    """A value with optional unit."""
    amount: float | str = 0
    unit: str = ""

    def __str__(self) -> str:
        if self.unit:
            return f"{self.amount} {self.unit}"
        return str(self.amount)


@dataclass
class Target(ASTNode):
    """Target of an intent (what the intent applies to)."""
    target_type: str = ""  # traffic, interface, vlan, protocol, subnet, service
    name: str = ""  # specific name/identifier
    qualifier: str = ""  # all, management, external, etc.

    def __str__(self) -> str:
        parts = [self.target_type]
        if self.qualifier:
            parts.append(self.qualifier)
        if self.name:
            parts.append(self.name)
        return " ".join(parts)


@dataclass
class Condition(ASTNode):
    """Condition clause (when/from/to/on)."""
    condition_type: str = ""  # when, from, to, on
    target: Target | None = None
    expression: str = ""

    def __str__(self) -> str:
        if self.target:
            return f"{self.condition_type} {self.target}"
        return f"{self.condition_type} {self.expression}"


@dataclass
class Method(ASTNode):
    """Method specification (using encryption, etc.)."""
    name: str = ""
    parameters: dict[str, Any] = field(default_factory=dict)

    def __str__(self) -> str:
        return self.name


@dataclass
class IntentStatement(ASTNode):
    """A single intent declaration."""
    action: str = ""  # ensure, deny, limit, allow, require
    target: Target | None = None
    conditions: list[Condition] = field(default_factory=list)
    value: Value | None = None
    method: Method | None = None
    raw_text: str = ""

    def __str__(self) -> str:
        parts = [self.action]
        if self.target:
            parts.append(str(self.target))
        for cond in self.conditions:
            parts.append(str(cond))
        if self.method:
            parts.append(f"using {self.method}")
        if self.value:
            parts.append(f"to {self.value}")
        return " ".join(parts)


@dataclass
class IntentProgram(ASTNode):
    """Collection of intent statements."""
    statements: list[IntentStatement] = field(default_factory=list)
    metadata: dict[str, str] = field(default_factory=dict)

    def __len__(self) -> int:
        return len(self.statements)

    def __iter__(self):
        return iter(self.statements)
