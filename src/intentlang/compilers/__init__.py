"""Vendor-specific compilers."""
from intentlang.compilers.cisco_ios import CiscoIOSCompiler
from intentlang.compilers.junos import JunOSCompiler
from intentlang.compilers.arista_eos import AristaEOSCompiler
from intentlang.compiler import register_compiler

# Auto-register compilers
register_compiler(CiscoIOSCompiler())
register_compiler(JunOSCompiler())
register_compiler(AristaEOSCompiler())
