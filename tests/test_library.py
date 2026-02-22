"""Tests for intent library."""
from intentlang.library import (
    list_templates, get_template, search_templates, INTENT_LIBRARY,
)


class TestLibrary:
    def test_list_all(self):
        templates = list_templates()
        assert len(templates) == len(INTENT_LIBRARY)

    def test_list_by_category(self):
        security = list_templates("security")
        assert all(t.category == "security" for t in security)
        assert len(security) >= 2

    def test_get_template(self):
        t = get_template("deny-telnet")
        assert t is not None
        assert t.name == "deny-telnet"

    def test_get_nonexistent(self):
        assert get_template("nonexistent") is None

    def test_search(self):
        results = search_templates("ssh")
        assert len(results) >= 1
        assert any("ssh" in t.name for t in results)

    def test_search_by_tag(self):
        results = search_templates("hardening")
        assert len(results) >= 1

    def test_template_to_program(self):
        t = get_template("deny-telnet")
        prog = t.to_program()
        assert len(prog) == 1
        assert prog.statements[0].action == "deny"

    def test_all_templates_parseable(self):
        for t in INTENT_LIBRARY:
            prog = t.to_program()
            assert len(prog) >= 1, f"Template {t.name} produced empty program"
