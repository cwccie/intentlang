"""JunOS compiler."""
from __future__ import annotations
from intentlang.compiler import Compiler
from intentlang.ast_nodes import IntentStatement


class JunOSCompiler(Compiler):
    """Compiles intent to JunOS set-style configuration."""

    @property
    def vendor(self) -> str:
        return "junos"

    def compile_statement(self, stmt: IntentStatement) -> list[str]:
        handler = getattr(self, f"_compile_{stmt.action}", None)
        if handler is None:
            raise NotImplementedError(f"Action '{stmt.action}' not implemented for JunOS")
        return handler(stmt)

    def _compile_ensure(self, stmt: IntentStatement) -> list[str]:
        lines: list[str] = []
        target = stmt.target
        if not target:
            return lines

        if target.target_type == "traffic" and stmt.method and stmt.method.name == "encryption":
            src = self._extract_condition(stmt, "from")
            lines.extend([
                "set security ipsec proposal INTENT-PROP protocol esp",
                "set security ipsec proposal INTENT-PROP authentication-algorithm hmac-sha-256-128",
                "set security ipsec proposal INTENT-PROP encryption-algorithm aes-256-cbc",
                "set security ipsec policy INTENT-POL proposals INTENT-PROP",
            ])
            if src:
                lines.append("set security ipsec vpn INTENT-VPN match-direction input")
                lines.append(f"set security address-book global address INTENT-SRC {src}")

        elif target.target_type in ("service", "protocol"):
            service = target.name.lower() if target.name else ""
            if service == "ssh":
                lines.extend([
                    "set system services ssh protocol-version v2",
                    "set system services ssh root-login deny",
                ])
            elif service == "ntp":
                lines.extend([
                    "set system ntp server 0.pool.ntp.org",
                    "set system ntp server 1.pool.ntp.org",
                ])

        return lines

    def _compile_deny(self, stmt: IntentStatement) -> list[str]:
        lines: list[str] = []
        target = stmt.target
        if not target:
            return lines

        if target.target_type == "protocol":
            protocol = target.name.lower() if target.name else ""
            if protocol == "telnet":
                lines.append("delete system services telnet")
                lines.append("set system services ssh")
            else:
                lines.append(
                    f"set firewall filter INTENT-DENY term BLOCK-{protocol.upper()}"
                    f" from protocol {protocol}"
                )
                lines.append(
                    f"set firewall filter INTENT-DENY term BLOCK-{protocol.upper()} then discard"
                )
                lines.append("set firewall filter INTENT-DENY term ALLOW-REST then accept")

        elif target.target_type == "traffic":
            src = self._extract_condition(stmt, "from")
            dst = self._extract_condition(stmt, "to")
            if src:
                lines.append(
                    f"set firewall filter INTENT-DENY term BLOCK from source-address {src}"
                )
            if dst:
                lines.append(
                    f"set firewall filter INTENT-DENY term BLOCK from destination-address {dst}"
                )
            lines.append("set firewall filter INTENT-DENY term BLOCK then discard")
            lines.append("set firewall filter INTENT-DENY term DEFAULT then accept")

        return lines

    def _compile_limit(self, stmt: IntentStatement) -> list[str]:
        lines: list[str] = []
        target = stmt.target
        if not target or not stmt.value:
            return lines

        rate = stmt.value.amount
        unit = stmt.value.unit.lower()
        if unit == "mbps":
            rate_str = f"{rate}m"
        elif unit == "gbps":
            rate_str = f"{rate}g"
        elif unit == "kbps":
            rate_str = f"{rate}k"
        else:
            rate_str = str(rate)

        if target.target_type == "vlan":
            vlan_id = target.name or "1"
            lines.extend([
                f"set firewall policer INTENT-LIMIT-VLAN{vlan_id}"
                f" if-exceeding bandwidth-limit {rate_str}",
                f"set firewall policer INTENT-LIMIT-VLAN{vlan_id}"
                f" if-exceeding burst-size-limit 1m",
                f"set firewall policer INTENT-LIMIT-VLAN{vlan_id} then discard",
            ])
        elif target.target_type == "traffic":
            lines.extend([
                f"set firewall policer INTENT-RATE-LIMIT if-exceeding bandwidth-limit {rate_str}",
                "set firewall policer INTENT-RATE-LIMIT if-exceeding burst-size-limit 1m",
                "set firewall policer INTENT-RATE-LIMIT then discard",
            ])

        return lines

    def _compile_allow(self, stmt: IntentStatement) -> list[str]:
        lines: list[str] = []
        src = self._extract_condition(stmt, "from")
        dst = self._extract_condition(stmt, "to")
        if src:
            lines.append(
                f"set firewall filter INTENT-ALLOW term PERMIT from source-address {src}"
            )
        if dst:
            lines.append(
                f"set firewall filter INTENT-ALLOW term PERMIT from destination-address {dst}"
            )
        lines.append("set firewall filter INTENT-ALLOW term PERMIT then accept")
        return lines

    def _compile_require(self, stmt: IntentStatement) -> list[str]:
        return self._compile_ensure(stmt)

    def _extract_condition(self, stmt: IntentStatement, cond_type: str) -> str:
        for cond in stmt.conditions:
            if cond.condition_type == cond_type:
                if cond.target and cond.target.name:
                    return cond.target.name
                if cond.expression:
                    return cond.expression
        return ""
