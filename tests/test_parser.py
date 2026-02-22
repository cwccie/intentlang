"""Tests for intent parser."""
import pytest
from intentlang.parser import parse_intent, ParseError


class TestParseActions:
    def test_deny(self):
        p = parse_intent("deny protocol telnet;")
        assert len(p) == 1
        assert p.statements[0].action == "deny"

    def test_ensure(self):
        p = parse_intent("ensure service ssh;")
        assert p.statements[0].action == "ensure"

    def test_limit(self):
        p = parse_intent("limit traffic on vlan 100 to 100 mbps;")
        assert p.statements[0].action == "limit"

    def test_allow(self):
        p = parse_intent("allow traffic from subnet 10.0.0.0/8;")
        assert p.statements[0].action == "allow"

    def test_require(self):
        p = parse_intent("require service ntp;")
        assert p.statements[0].action == "require"

    def test_invalid_action(self):
        with pytest.raises(ParseError):
            parse_intent("destroy everything;")


class TestParseTargets:
    def test_protocol_target(self):
        p = parse_intent("deny protocol telnet;")
        assert p.statements[0].target.target_type == "protocol"
        assert p.statements[0].target.name == "telnet"

    def test_service_target(self):
        p = parse_intent("ensure service ssh;")
        assert p.statements[0].target.target_type == "service"
        assert p.statements[0].target.name == "ssh"

    def test_vlan_target(self):
        p = parse_intent("limit traffic on vlan 100 to 50 mbps;")
        stmt = p.statements[0]
        assert stmt.target.target_type == "traffic"

    def test_traffic_target(self):
        p = parse_intent("deny traffic from subnet 10.0.0.0/8;")
        assert p.statements[0].target.target_type == "traffic"

    def test_interface_target(self):
        p = parse_intent("limit traffic on interface GigabitEthernet0/1 to 100 mbps;")
        assert p.statements[0].target.target_type == "traffic"


class TestParseConditions:
    def test_from_condition(self):
        p = parse_intent("deny traffic from subnet 10.0.0.0/8;")
        conds = p.statements[0].conditions
        assert any(c.condition_type == "from" for c in conds)

    def test_on_condition(self):
        p = parse_intent("deny protocol telnet on all interfaces;")
        conds = p.statements[0].conditions
        assert any(c.condition_type == "on" for c in conds)

    def test_to_subnet_condition(self):
        p = parse_intent("allow traffic from subnet 10.0.0.0/8 to subnet 172.16.0.0/12;")
        stmt = p.statements[0]
        assert len(stmt.conditions) >= 1


class TestParseValues:
    def test_mbps_value(self):
        p = parse_intent("limit traffic on vlan 100 to 100 mbps;")
        assert p.statements[0].value is not None
        assert p.statements[0].value.amount == 100
        assert p.statements[0].value.unit == "mbps"

    def test_gbps_value(self):
        p = parse_intent("limit traffic on vlan 200 to 1 gbps;")
        assert p.statements[0].value.unit == "gbps"


class TestParseMethods:
    def test_using_encryption(self):
        p = parse_intent("ensure traffic from subnet 10.0.0.0/8 using encryption;")
        assert p.statements[0].method is not None
        assert p.statements[0].method.name == "encryption"


class TestParseProgram:
    def test_multi_statement(self, multi_intent):
        assert len(multi_intent) == 4

    def test_comments_skipped(self):
        p = parse_intent("# This is a comment\ndeny protocol telnet;")
        assert len(p) == 1

    def test_empty_lines_skipped(self):
        p = parse_intent("\n\n\ndeny protocol telnet;\n\n")
        assert len(p) == 1

    def test_metadata_from_comments(self):
        p = parse_intent("# author: Corey\ndeny protocol telnet;")
        assert p.metadata.get("author") == "Corey"

    def test_no_semicolon(self):
        p = parse_intent("deny protocol telnet")
        assert len(p) == 1
