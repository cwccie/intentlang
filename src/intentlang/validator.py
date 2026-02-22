"""Intent validation."""
from __future__ import annotations
import re
import logging
from dataclasses import dataclass, field

from intentlang.ast_nodes import IntentProgram, IntentStatement

logger = logging.getLogger(__name__)


@dataclass
class ValidationIssue:
    """A validation issue."""
    level: str  # error, warning, info
    message: str
    line: int = 0
    statement: str = ""


@dataclass
class ValidationResult:
    """Validation result."""
    issues: list[ValidationIssue] = field(default_factory=list)

    @property
    def valid(self) -> bool:
        return not any(i.level == "error" for i in self.issues)

    @property
    def errors(self) -> list[ValidationIssue]:
        return [i for i in self.issues if i.level == "error"]

    @property
    def warnings(self) -> list[ValidationIssue]:
        return [i for i in self.issues if i.level == "warning"]


VALID_ACTIONS = {"ensure", "deny", "limit", "allow", "require"}
VALID_TARGET_TYPES = {"traffic", "interface", "vlan", "protocol", "subnet", "service", "route"}
VALID_UNITS = {"mbps", "gbps", "kbps", "ms", "s", "%"}
CIDR_PATTERN = re.compile(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}/\d{1,2}$")


class IntentValidator:
    """Validates intent programs for semantic correctness."""

    def validate(self, program: IntentProgram) -> ValidationResult:
        result = ValidationResult()
        for stmt in program:
            self._validate_statement(stmt, result)
        return result

    def _validate_statement(self, stmt: IntentStatement, result: ValidationResult) -> None:
        # Check action
        if stmt.action not in VALID_ACTIONS:
            result.issues.append(ValidationIssue(
                level="error", message=f"Invalid action: {stmt.action}",
                line=stmt.line, statement=stmt.raw_text,
            ))

        # Check target
        if stmt.target:
            if stmt.target.target_type and stmt.target.target_type not in VALID_TARGET_TYPES:
                result.issues.append(ValidationIssue(
                    level="warning",
                    message=f"Unknown target type: {stmt.target.target_type}",
                    line=stmt.line, statement=stmt.raw_text,
                ))

        # Check value for limit actions
        if stmt.action == "limit" and not stmt.value:
            result.issues.append(ValidationIssue(
                level="error",
                message="'limit' action requires a value (e.g., 'to 100 mbps')",
                line=stmt.line, statement=stmt.raw_text,
            ))

        if stmt.value:
            if stmt.value.unit and stmt.value.unit not in VALID_UNITS:
                result.issues.append(ValidationIssue(
                    level="warning", message=f"Unknown unit: {stmt.value.unit}",
                    line=stmt.line, statement=stmt.raw_text,
                ))
            if isinstance(stmt.value.amount, (int, float)) and stmt.value.amount < 0:
                result.issues.append(ValidationIssue(
                    level="error", message="Value cannot be negative",
                    line=stmt.line, statement=stmt.raw_text,
                ))

        # Check subnet conditions have valid CIDR
        for cond in stmt.conditions:
            if cond.target and cond.target.target_type == "subnet" and cond.target.name:
                if not CIDR_PATTERN.match(cond.target.name):
                    result.issues.append(ValidationIssue(
                        level="warning",
                        message=f"Subnet '{cond.target.name}' doesn't look like valid CIDR",
                        line=stmt.line, statement=stmt.raw_text,
                    ))

        # Check deny without target
        if stmt.action == "deny" and not stmt.target:
            result.issues.append(ValidationIssue(
                level="error", message="'deny' action requires a target",
                line=stmt.line, statement=stmt.raw_text,
            ))


def validate_intent(program: IntentProgram) -> ValidationResult:
    """Convenience function to validate an intent program."""
    return IntentValidator().validate(program)
