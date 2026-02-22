"""Tests for compilers."""
from intentlang.compiler import get_compiler, list_vendors, CompilationResult
import intentlang.compilers  # noqa: F401


class TestCompilerRegistry:
    def test_list_vendors(self):
        vendors = list_vendors()
        assert "cisco_ios" in vendors
        assert "junos" in vendors
        assert "arista_eos" in vendors

    def test_get_compiler(self):
        assert get_compiler("cisco_ios") is not None
        assert get_compiler("nonexistent") is None


class TestCiscoIOS:
    def test_deny_telnet(self, simple_deny, cisco_compiler):
        result = cisco_compiler.compile_program(simple_deny)
        assert result.success
        config = result.to_config()
        assert "transport input ssh" in config
        assert "no transport input telnet" in config

    def test_ensure_ssh(self, simple_ensure, cisco_compiler):
        result = cisco_compiler.compile_program(simple_ensure)
        config = result.to_config()
        assert "ssh version 2" in config

    def test_limit_vlan(self, limit_intent, cisco_compiler):
        result = cisco_compiler.compile_program(limit_intent)
        config = result.to_config()
        assert "policy-map" in config
        assert "police" in config

    def test_encrypt_traffic(self, encrypt_intent, cisco_compiler):
        result = cisco_compiler.compile_program(encrypt_intent)
        config = result.to_config()
        assert "crypto" in config or "access-list" in config

    def test_allow_traffic(self, allow_intent, cisco_compiler):
        result = cisco_compiler.compile_program(allow_intent)
        config = result.to_config()
        assert "permit" in config

    def test_multi_intent(self, multi_intent, cisco_compiler):
        result = cisco_compiler.compile_program(multi_intent)
        assert result.success
        assert len(result.config_lines) > 5


class TestJunOS:
    def test_deny_telnet(self, simple_deny, junos_compiler):
        result = junos_compiler.compile_program(simple_deny)
        config = result.to_config()
        assert "delete system services telnet" in config

    def test_ensure_ssh(self, simple_ensure, junos_compiler):
        result = junos_compiler.compile_program(simple_ensure)
        config = result.to_config()
        assert "set system services ssh" in config

    def test_limit_vlan(self, limit_intent, junos_compiler):
        result = junos_compiler.compile_program(limit_intent)
        config = result.to_config()
        assert "policer" in config

    def test_allow_traffic(self, allow_intent, junos_compiler):
        result = junos_compiler.compile_program(allow_intent)
        config = result.to_config()
        assert "firewall filter" in config

    def test_multi_intent(self, multi_intent, junos_compiler):
        result = junos_compiler.compile_program(multi_intent)
        assert result.success


class TestAristaEOS:
    def test_deny_telnet(self, simple_deny, arista_compiler):
        result = arista_compiler.compile_program(simple_deny)
        config = result.to_config()
        assert "shutdown" in config  # management telnet shutdown
        assert "ssh" in config.lower()

    def test_ensure_ssh(self, simple_ensure, arista_compiler):
        result = arista_compiler.compile_program(simple_ensure)
        config = result.to_config()
        assert "management ssh" in config

    def test_limit_vlan(self, limit_intent, arista_compiler):
        result = arista_compiler.compile_program(limit_intent)
        config = result.to_config()
        assert "policy-map" in config

    def test_allow_traffic(self, allow_intent, arista_compiler):
        result = arista_compiler.compile_program(allow_intent)
        config = result.to_config()
        assert "permit" in config


class TestCompilationResult:
    def test_success(self):
        r = CompilationResult(vendor="test", config_lines=["line1"])
        assert r.success
        assert r.to_config() == "line1"

    def test_failure(self):
        r = CompilationResult(vendor="test", errors=["something failed"])
        assert not r.success
