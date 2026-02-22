"""Cisco IOS compiler."""
from __future__ import annotations
from intentlang.compiler import Compiler
from intentlang.ast_nodes import IntentStatement


class CiscoIOSCompiler(Compiler):
    """Compiles intent to Cisco IOS configuration."""

    @property
    def vendor(self) -> str:
        return "cisco_ios"

    def compile_statement(self, stmt: IntentStatement) -> list[str]:
        handler = getattr(self, f"_compile_{stmt.action}", None)
        if handler is None:
            raise NotImplementedError(f"Action '{stmt.action}' not implemented for Cisco IOS")
        return handler(stmt)

    def _compile_ensure(self, stmt: IntentStatement) -> list[str]:
        lines: list[str] = []
        target = stmt.target
        if not target:
            return lines

        if target.target_type == "traffic" and stmt.method and stmt.method.name == "encryption":
            # Generate crypto map / IPsec config
            src = self._extract_condition(stmt, "from")
            dst = self._extract_condition(stmt, "to")
            lines.append("ip access-list extended INTENT-ENCRYPT")
            if src and dst:
                lines.append(f" permit ip {src} {dst}")
            elif src:
                lines.append(f" permit ip {src} any")
            else:
                lines.append(" permit ip any any")
            lines.append("!")
            lines.append("crypto ipsec transform-set INTENT-TS esp-aes 256 esp-sha256-hmac")
            lines.append(" mode tunnel")

        elif target.target_type == "service" or target.target_type == "protocol":
            service = target.name.lower() if target.name else ""
            if service == "ssh":
                lines.extend([
                    "ip ssh version 2",
                    "line vty 0 15",
                    " transport input ssh",
                    " login local",
                ])
            elif service == "ntp":
                lines.append("ntp server 0.pool.ntp.org")
                lines.append("ntp server 1.pool.ntp.org")

        return lines

    def _compile_deny(self, stmt: IntentStatement) -> list[str]:
        lines: list[str] = []
        target = stmt.target
        if not target:
            return lines

        if target.target_type == "protocol":
            protocol = target.name.lower() if target.name else ""
            if protocol == "telnet":
                lines.extend([
                    "line vty 0 15",
                    " transport input ssh",
                    " no transport input telnet",
                ])
            else:
                scope = self._get_scope(stmt)
                lines.append(f"ip access-list extended INTENT-DENY-{protocol.upper()}")
                lines.append(f" deny {protocol} any any")
                lines.append(" permit ip any any")
                if scope:
                    lines.append(f"interface {scope}")
                    lines.append(f" ip access-group INTENT-DENY-{protocol.upper()} in")

        elif target.target_type == "traffic":
            src = self._extract_condition(stmt, "from")
            dst = self._extract_condition(stmt, "to")
            lines.append("ip access-list extended INTENT-DENY-TRAFFIC")
            if src and dst:
                lines.append(f" deny ip {src} {dst}")
            elif src:
                lines.append(f" deny ip {src} any")
            elif dst:
                lines.append(f" deny ip any {dst}")
            lines.append(" permit ip any any")

        return lines

    def _compile_limit(self, stmt: IntentStatement) -> list[str]:
        lines: list[str] = []
        target = stmt.target
        if not target or not stmt.value:
            return lines

        rate = int(stmt.value.amount)
        unit = stmt.value.unit.lower()
        if unit == "mbps":
            rate_bps = rate * 1000000
        elif unit == "gbps":
            rate_bps = rate * 1000000000
        elif unit == "kbps":
            rate_bps = rate * 1000
        else:
            rate_bps = rate

        if target.target_type == "vlan":
            vlan_id = target.name or "1"
            lines.extend([
                f"policy-map INTENT-LIMIT-VLAN{vlan_id}",
                " class class-default",
                f"  police {rate_bps} conform-action transmit exceed-action drop",
                "!",
                f"interface Vlan{vlan_id}",
                f" service-policy input INTENT-LIMIT-VLAN{vlan_id}",
            ])
        elif target.target_type == "traffic":
            scope = self._get_scope(stmt)
            lines.extend([
                "policy-map INTENT-RATE-LIMIT",
                " class class-default",
                f"  police {rate_bps} conform-action transmit exceed-action drop",
            ])
            if scope:
                lines.append(f"interface {scope}")
                lines.append(" service-policy input INTENT-RATE-LIMIT")

        return lines

    def _compile_allow(self, stmt: IntentStatement) -> list[str]:
        lines: list[str] = []
        target = stmt.target
        if not target:
            return lines

        src = self._extract_condition(stmt, "from")
        dst = self._extract_condition(stmt, "to")
        lines.append("ip access-list extended INTENT-ALLOW")
        if src and dst:
            lines.append(f" permit ip {src} {dst}")
        elif src:
            lines.append(f" permit ip {src} any")
        elif dst:
            lines.append(f" permit ip any {dst}")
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

    def _get_scope(self, stmt: IntentStatement) -> str:
        for cond in stmt.conditions:
            if cond.condition_type == "on":
                if cond.target and cond.target.name:
                    return cond.target.name
                if cond.expression:
                    return cond.expression
        return ""
