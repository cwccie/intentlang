"""Arista EOS compiler."""
from __future__ import annotations
from intentlang.compiler import Compiler
from intentlang.ast_nodes import IntentStatement


class AristaEOSCompiler(Compiler):
    """Compiles intent to Arista EOS configuration."""

    @property
    def vendor(self) -> str:
        return "arista_eos"

    def compile_statement(self, stmt: IntentStatement) -> list[str]:
        handler = getattr(self, f"_compile_{stmt.action}", None)
        if handler is None:
            raise NotImplementedError(f"Action '{stmt.action}' not implemented for Arista EOS")
        return handler(stmt)

    def _compile_ensure(self, stmt: IntentStatement) -> list[str]:
        lines: list[str] = []
        target = stmt.target
        if not target:
            return lines

        if target.target_type in ("service", "protocol"):
            service = target.name.lower() if target.name else ""
            if service == "ssh":
                lines.extend([
                    "management ssh",
                    "   idle-timeout 15",
                    "   no shutdown",
                    "!",
                    "management api http-commands",
                    "   no shutdown",
                ])
            elif service == "ntp":
                lines.extend([
                    "ntp server 0.pool.ntp.org",
                    "ntp server 1.pool.ntp.org",
                ])

        elif target.target_type == "traffic" and stmt.method and stmt.method.name == "encryption":
            src = self._extract_condition(stmt, "from")
            lines.append("ip access-list INTENT-ENCRYPT")
            if src:
                lines.append(f"   permit ip {src} any")
            else:
                lines.append("   permit ip any any")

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
                    "management telnet",
                    "   shutdown",
                    "!",
                    "management ssh",
                    "   no shutdown",
                ])
            else:
                lines.append(f"ip access-list INTENT-DENY-{protocol.upper()}")
                lines.append(f"   deny {protocol} any any")
                lines.append("   permit ip any any")

        elif target.target_type == "traffic":
            src = self._extract_condition(stmt, "from")
            dst = self._extract_condition(stmt, "to")
            lines.append("ip access-list INTENT-DENY-TRAFFIC")
            if src and dst:
                lines.append(f"   deny ip {src} {dst}")
            elif src:
                lines.append(f"   deny ip {src} any")
            elif dst:
                lines.append(f"   deny ip any {dst}")
            lines.append("   permit ip any any")

        return lines

    def _compile_limit(self, stmt: IntentStatement) -> list[str]:
        lines: list[str] = []
        target = stmt.target
        if not target or not stmt.value:
            return lines

        rate = int(stmt.value.amount)
        unit = stmt.value.unit.lower()
        if unit == "mbps":
            rate_kbps = rate * 1000
        elif unit == "gbps":
            rate_kbps = rate * 1000000
        elif unit == "kbps":
            rate_kbps = rate
        else:
            rate_kbps = rate

        # Determine VLAN ID from target or conditions
        vlan_id = None
        if target.target_type == "vlan":
            vlan_id = target.name or "1"
        elif target.target_type == "traffic":
            # Check conditions for a vlan reference (e.g., "on vlan 100")
            vlan_id = self._extract_vlan_from_conditions(stmt)

        if vlan_id:
            lines.extend([
                f"policy-map INTENT-LIMIT-VLAN{vlan_id}",
                "   class class-default",
                f"      police rate {rate_kbps} kbps burst-size 64 kbytes",
                "!",
                f"interface Vlan{vlan_id}",
                f"   service-policy input INTENT-LIMIT-VLAN{vlan_id}",
            ])
        elif target.target_type == "traffic":
            scope = self._get_scope(stmt)
            lines.extend([
                "policy-map INTENT-RATE-LIMIT",
                "   class class-default",
                f"      police rate {rate_kbps} kbps burst-size 64 kbytes",
            ])
            if scope:
                lines.append(f"interface {scope}")
                lines.append("   service-policy input INTENT-RATE-LIMIT")

        return lines

    def _compile_allow(self, stmt: IntentStatement) -> list[str]:
        lines: list[str] = []
        src = self._extract_condition(stmt, "from")
        dst = self._extract_condition(stmt, "to")
        lines.append("ip access-list INTENT-ALLOW")
        if src and dst:
            lines.append(f"   permit ip {src} {dst}")
        elif src:
            lines.append(f"   permit ip {src} any")
        elif dst:
            lines.append(f"   permit ip any {dst}")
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

    def _extract_vlan_from_conditions(self, stmt: IntentStatement) -> str | None:
        """Extract VLAN ID from 'on vlan X' conditions."""
        for cond in stmt.conditions:
            if cond.condition_type == "on" and cond.target:
                if cond.target.target_type == "vlan" and cond.target.name:
                    return cond.target.name
        return None

    def _get_scope(self, stmt: IntentStatement) -> str:
        for cond in stmt.conditions:
            if cond.condition_type == "on":
                if cond.target and cond.target.name:
                    return cond.target.name
                if cond.expression:
                    return cond.expression
        return ""
