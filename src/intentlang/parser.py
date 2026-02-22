"""Intent DSL parser."""
from __future__ import annotations
import logging
import re

from intentlang.ast_nodes import (
    IntentStatement, IntentProgram, Target, Condition, Value, Method,
)

logger = logging.getLogger(__name__)

ACTIONS = {"ensure", "deny", "limit", "allow", "require"}
TARGET_TYPES = {"traffic", "interface", "vlan", "protocol", "subnet", "service", "route"}
CONDITION_WORDS = {"when", "from", "to", "on", "for"}
METHOD_WORDS = {"using", "with", "via"}
QUALIFIERS = {"all", "management", "external", "internal", "guest", "default"}


class ParseError(Exception):
    """Parser error with location info."""
    def __init__(self, message: str, line: int = 0, col: int = 0):
        self.line = line
        self.col = col
        super().__init__(f"Line {line}: {message}")


class IntentParser:
    """Parses intent DSL text into AST."""

    def parse(self, text: str) -> IntentProgram:
        """Parse intent text into a program."""
        program = IntentProgram()
        lines = text.strip().split("\n")

        for line_num, line in enumerate(lines, 1):
            line = line.strip()
            # Skip empty lines and comments
            if not line or line.startswith("#") or line.startswith("//"):
                if line.startswith("#") and ":" in line:
                    key, _, val = line[1:].partition(":")
                    program.metadata[key.strip()] = val.strip()
                continue

            # Remove trailing semicolon
            if line.endswith(";"):
                line = line[:-1].strip()

            try:
                stmt = self._parse_statement(line, line_num)
                program.statements.append(stmt)
            except ParseError:
                raise
            except Exception as e:
                raise ParseError(str(e), line=line_num)

        return program

    def _parse_statement(self, text: str, line_num: int) -> IntentStatement:
        """Parse a single intent statement."""
        tokens = self._tokenize(text)
        if not tokens:
            raise ParseError("Empty statement", line=line_num)

        stmt = IntentStatement(line=line_num, raw_text=text)
        pos = 0

        # Parse action
        if tokens[pos].lower() not in ACTIONS:
            raise ParseError(
                f"Expected action (ensure/deny/limit/allow/require), got '{tokens[pos]}'",
                line=line_num,
            )
        stmt.action = tokens[pos].lower()
        pos += 1

        # Parse target
        stmt.target, pos = self._parse_target(tokens, pos, line_num)

        # Parse conditions, methods, values
        while pos < len(tokens):
            token = tokens[pos].lower()

            if token in METHOD_WORDS:
                method, pos = self._parse_method(tokens, pos, line_num)
                stmt.method = method
            elif token == "to" and pos + 1 < len(tokens) and self._is_numeric(tokens[pos + 1]):
                val, pos = self._parse_value(tokens, pos, line_num)
                stmt.value = val
            elif token in CONDITION_WORDS:
                cond, pos = self._parse_condition(tokens, pos, line_num)
                stmt.conditions.append(cond)
            else:
                pos += 1  # Skip unknown tokens

        return stmt

    def _tokenize(self, text: str) -> list[str]:
        """Split text into tokens."""
        # Keep CIDR notation together
        return re.findall(r'\d+\.\d+\.\d+\.\d+/\d+|\S+', text)

    def _parse_target(
        self, tokens: list[str], pos: int, line_num: int
    ) -> tuple[Target, int]:
        """Parse a target specification."""
        target = Target(line=line_num)

        if pos >= len(tokens):
            raise ParseError("Expected target after action", line=line_num)

        token = tokens[pos].lower()

        if token in TARGET_TYPES:
            target.target_type = token
            pos += 1
            # Check for qualifier or name
            if pos < len(tokens) and tokens[pos].lower() in QUALIFIERS:
                target.qualifier = tokens[pos].lower()
                pos += 1
            if (
                pos < len(tokens)
                and tokens[pos].lower() not in CONDITION_WORDS | METHOD_WORDS | {"to"}
            ):
                if (
                    tokens[pos].lower() not in ACTIONS
                    and tokens[pos].lower() not in TARGET_TYPES
                ):
                    target.name = tokens[pos]
                    pos += 1
        elif token in QUALIFIERS:
            target.qualifier = token
            pos += 1
            if pos < len(tokens) and tokens[pos].lower() in TARGET_TYPES:
                target.target_type = tokens[pos].lower()
                pos += 1
        else:
            target.name = token
            pos += 1

        return target, pos

    def _parse_condition(
        self, tokens: list[str], pos: int, line_num: int
    ) -> tuple[Condition, int]:
        """Parse a condition clause."""
        cond = Condition(line=line_num, condition_type=tokens[pos].lower())
        pos += 1

        if pos < len(tokens):
            token = tokens[pos].lower()
            if token in TARGET_TYPES or token in QUALIFIERS:
                target, pos = self._parse_target(tokens, pos, line_num)
                cond.target = target
            else:
                cond.expression = tokens[pos]
                pos += 1

        return cond, pos

    def _parse_method(
        self, tokens: list[str], pos: int, line_num: int
    ) -> tuple[Method, int]:
        """Parse a method specification."""
        pos += 1  # Skip 'using'/'with'/'via'
        method = Method(line=line_num)
        if pos < len(tokens):
            method.name = tokens[pos].lower()
            pos += 1
        return method, pos

    def _parse_value(
        self, tokens: list[str], pos: int, line_num: int
    ) -> tuple[Value, int]:
        """Parse a value specification."""
        if tokens[pos].lower() == "to":
            pos += 1
        value = Value(line=line_num)
        if pos < len(tokens) and self._is_numeric(tokens[pos]):
            value.amount = float(tokens[pos])
            pos += 1
            if pos < len(tokens) and tokens[pos].lower() in (
                "mbps", "gbps", "kbps", "ms", "s", "%"
            ):
                value.unit = tokens[pos].lower()
                pos += 1
        return value, pos

    def _is_numeric(self, token: str) -> bool:
        try:
            float(token)
            return True
        except ValueError:
            return False

    def _looks_like_value(self, tokens: list[str], pos: int) -> bool:
        """Check if tokens after 'to' look like a value (number + unit)."""
        if pos + 1 < len(tokens) and self._is_numeric(tokens[pos + 1]):
            return True
        return False


def parse_intent(text: str) -> IntentProgram:
    """Convenience function to parse intent text."""
    return IntentParser().parse(text)
