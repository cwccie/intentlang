"""Test fixtures for intentlang."""
import pytest
from intentlang.parser import parse_intent
from intentlang.validator import IntentValidator
from intentlang.compiler import get_compiler
import intentlang.compilers  # noqa: F401 — Register compilers


@pytest.fixture
def simple_deny():
    return parse_intent("deny protocol telnet on all interfaces;")


@pytest.fixture
def simple_ensure():
    return parse_intent("ensure service ssh on management interfaces;")


@pytest.fixture
def limit_intent():
    return parse_intent("limit traffic on vlan 100 to 100 mbps;")


@pytest.fixture
def encrypt_intent():
    return parse_intent("ensure traffic from subnet 10.0.0.0/8 to external using encryption;")


@pytest.fixture
def allow_intent():
    return parse_intent("allow traffic from subnet 192.168.1.0/24 to subnet 10.0.0.0/8;")


@pytest.fixture
def multi_intent():
    return parse_intent("""
deny protocol telnet on all interfaces;
require service ssh on management interfaces;
limit traffic on vlan 100 to 100 mbps;
allow traffic from subnet 192.168.1.0/24 to subnet 10.0.0.0/8;
""")


@pytest.fixture
def validator():
    return IntentValidator()


@pytest.fixture
def cisco_compiler():
    return get_compiler("cisco_ios")


@pytest.fixture
def junos_compiler():
    return get_compiler("junos")


@pytest.fixture
def arista_compiler():
    return get_compiler("arista_eos")
