"""CLI interface for intentlang."""
from __future__ import annotations
import logging
import sys
import click

from intentlang.parser import parse_intent
from intentlang.validator import validate_intent
from intentlang.compiler import get_compiler, list_vendors
from intentlang.library import list_templates, search_templates
import intentlang.compilers  # noqa: F401 — Register compilers


@click.group()
@click.option("--verbose", "-v", is_flag=True, help="Enable verbose logging")
def cli(verbose: bool) -> None:
    """intentlang — Network intent DSL."""
    level = logging.DEBUG if verbose else logging.INFO
    logging.basicConfig(level=level, format="%(name)s %(levelname)s: %(message)s")


@cli.command()
@click.argument("file", type=click.Path(exists=True))
@click.option("--vendor", "-V", required=True, help="Target vendor (cisco_ios, junos, arista_eos)")
@click.option("--output", "-o", type=click.Path(), help="Output file (default: stdout)")
def compile(file: str, vendor: str, output: str | None) -> None:
    """Compile intent file to vendor config."""
    with open(file) as f:
        text = f.read()

    program = parse_intent(text)
    validation = validate_intent(program)
    if not validation.valid:
        for issue in validation.errors:
            click.echo(f"ERROR line {issue.line}: {issue.message}", err=True)
        sys.exit(1)

    for w in validation.warnings:
        click.echo(f"WARNING line {w.line}: {w.message}", err=True)

    compiler = get_compiler(vendor)
    if compiler is None:
        click.echo(f"Unknown vendor: {vendor}. Available: {', '.join(list_vendors())}", err=True)
        sys.exit(1)

    result = compiler.compile_program(program)
    config = result.to_config()

    if output:
        with open(output, "w") as f:
            f.write(config + "\n")
        click.echo(f"Written to {output}")
    else:
        click.echo(config)

    if result.warnings:
        for w in result.warnings:
            click.echo(f"COMPILER WARNING: {w}", err=True)


@cli.command()
@click.argument("file", type=click.Path(exists=True))
def validate(file: str) -> None:
    """Validate an intent file."""
    with open(file) as f:
        text = f.read()

    program = parse_intent(text)
    result = validate_intent(program)

    if result.valid:
        click.echo(f"Valid: {len(program)} intent(s)")
    else:
        for issue in result.issues:
            click.echo(f"{issue.level.upper()} line {issue.line}: {issue.message}")
        sys.exit(1)


@cli.command()
@click.argument("file", type=click.Path(exists=True))
def parse(file: str) -> None:
    """Parse intent file and show AST."""
    with open(file) as f:
        text = f.read()

    program = parse_intent(text)
    for stmt in program:
        click.echo(f"  Action: {stmt.action}")
        if stmt.target:
            click.echo(f"  Target: {stmt.target}")
        for cond in stmt.conditions:
            click.echo(f"  Condition: {cond}")
        if stmt.method:
            click.echo(f"  Method: {stmt.method}")
        if stmt.value:
            click.echo(f"  Value: {stmt.value}")
        click.echo()


@cli.command("list-intents")
@click.option("--category", "-c", help="Filter by category")
@click.option("--search", "-s", help="Search templates")
def list_intents(category: str | None, search: str | None) -> None:
    """List built-in intent templates."""
    if search:
        templates = search_templates(search)
    else:
        templates = list_templates(category)

    for t in templates:
        click.echo(f"  {t.name:25s} [{t.category:15s}] {t.description}")
