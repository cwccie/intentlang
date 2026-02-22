"""Tests for intent validation."""
from intentlang.parser import parse_intent
from intentlang.validator import validate_intent


class TestValidation:
    def test_valid_deny(self, simple_deny, validator):
        result = validator.validate(simple_deny)
        assert result.valid

    def test_valid_limit(self, limit_intent, validator):
        result = validator.validate(limit_intent)
        assert result.valid

    def test_limit_without_value(self, validator):
        prog = parse_intent("limit traffic on vlan 100;")
        result = validator.validate(prog)
        assert not result.valid
        assert any("requires a value" in e.message for e in result.errors)

    def test_valid_multi(self, multi_intent, validator):
        result = validator.validate(multi_intent)
        assert result.valid

    def test_subnet_warning(self, validator):
        prog = parse_intent("deny traffic from subnet not-a-cidr;")
        result = validator.validate(prog)
        assert any("CIDR" in w.message for w in result.warnings)

    def test_valid_cidr(self, validator):
        prog = parse_intent("allow traffic from subnet 10.0.0.0/8;")
        result = validator.validate(prog)
        assert not any("CIDR" in w.message for w in result.warnings)


class TestConvenience:
    def test_validate_intent_func(self, simple_deny):
        result = validate_intent(simple_deny)
        assert result.valid
