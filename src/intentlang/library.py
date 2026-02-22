"""Pre-built intent library with common network patterns."""
from __future__ import annotations
from dataclasses import dataclass
from intentlang.parser import parse_intent
from intentlang.ast_nodes import IntentProgram


@dataclass
class IntentTemplate:
    """A pre-built intent template."""
    name: str
    description: str
    category: str
    intent_text: str
    tags: list[str]

    def to_program(self) -> IntentProgram:
        return parse_intent(self.intent_text)


INTENT_LIBRARY: list[IntentTemplate] = [
    IntentTemplate(
        name="deny-telnet",
        description="Block Telnet access on all VTY lines",
        category="security",
        intent_text="deny protocol telnet on all interfaces;",
        tags=["security", "hardening", "compliance"],
    ),
    IntentTemplate(
        name="require-ssh",
        description="Ensure SSH v2 is enabled for management access",
        category="security",
        intent_text="require service ssh on management interfaces;",
        tags=["security", "hardening"],
    ),
    IntentTemplate(
        name="encrypt-external",
        description="Encrypt all traffic leaving the internal network",
        category="security",
        intent_text="ensure traffic from subnet 10.0.0.0/8 to external using encryption;",
        tags=["security", "encryption", "ipsec"],
    ),
    IntentTemplate(
        name="rate-limit-guest",
        description="Rate limit guest VLAN to 100 Mbps",
        category="qos",
        intent_text="limit traffic on vlan 100 to 100 mbps;",
        tags=["qos", "guest", "bandwidth"],
    ),
    IntentTemplate(
        name="deny-rfc1918-external",
        description="Block RFC1918 addresses on external interfaces",
        category="security",
        intent_text=(
            "deny traffic from subnet 10.0.0.0/8 on external interfaces;\n"
            "deny traffic from subnet 172.16.0.0/12 on external interfaces;\n"
            "deny traffic from subnet 192.168.0.0/16 on external interfaces;"
        ),
        tags=["security", "bogon", "filtering"],
    ),
    IntentTemplate(
        name="require-ntp",
        description="Ensure NTP is configured for time synchronization",
        category="operations",
        intent_text="ensure service ntp;",
        tags=["operations", "ntp", "compliance"],
    ),
    IntentTemplate(
        name="allow-management",
        description="Allow management traffic from admin subnet",
        category="access-control",
        intent_text="allow traffic from subnet 10.255.0.0/24 to subnet 10.0.0.0/8;",
        tags=["access-control", "management"],
    ),
    IntentTemplate(
        name="limit-bandwidth-100m",
        description="Rate limit interface to 100 Mbps",
        category="qos",
        intent_text="limit traffic on interface GigabitEthernet0/1 to 100 mbps;",
        tags=["qos", "bandwidth"],
    ),
]


def get_template(name: str) -> IntentTemplate | None:
    for t in INTENT_LIBRARY:
        if t.name == name:
            return t
    return None


def list_templates(category: str | None = None) -> list[IntentTemplate]:
    if category:
        return [t for t in INTENT_LIBRARY if t.category == category]
    return INTENT_LIBRARY


def search_templates(query: str) -> list[IntentTemplate]:
    query = query.lower()
    return [
        t for t in INTENT_LIBRARY
        if query in t.name.lower()
        or query in t.description.lower()
        or any(query in tag for tag in t.tags)
    ]
