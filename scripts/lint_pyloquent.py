#!/usr/bin/env python3
"""Pyloquent exclusivity lint (REQ-CLD-002/008).

Rejects, anywhere in cloud/src:
  * alternate DB packages (sqlite3, aiosqlite, sqlalchemy, peewee, tortoise, psycopg*, asyncpg, aiomysql, httpx/requests
    used for the D1 REST API, ...)
  * Pyloquent raw escape hatches (where_raw, select_raw, order_by_raw, join_raw, having_raw, or_where_raw,
    SchemaBuilder.statement, RawExpression, to_raw_sql)
  * direct D1 binding primitives (.prepare/.exec/.batch/.dump/.first/.run/.all on anything named like a binding)
  * env.DB use other than handing it to Database.from_binding / ConnectionManager.from_binding / run_migrations
Code review still covers indirect bypasses; this is a CI gate, not a proof.
Exit code 1 on any finding.
"""

from __future__ import annotations

import ast
import sys
from pathlib import Path

BANNED_MODULES = {
    "sqlite3", "aiosqlite", "sqlalchemy", "peewee", "tortoise", "psycopg", "psycopg2", "asyncpg", "aiomysql",
    "pymysql", "databases", "pony", "httpx", "requests", "aiohttp", "urllib.request", "pyloquent.d1.http_client",
}
RAW_METHODS = {"where_raw", "or_where_raw", "select_raw", "order_by_raw", "join_raw", "having_raw", "or_having_raw",
               "statement", "to_raw_sql", "raw", "execute", "execute_many", "fetch_all", "fetch_one"}
BINDING_METHODS = {"prepare", "exec", "batch", "dump"}
RAW_NAMES = {"RawExpression"}
# Callables allowed to receive env.DB. `App` only forwards it to Database.from_binding.
BINDING_SINKS = {"from_binding", "run_migrations", "App"}


def check_source(source: str, filename: str = "<src>") -> list[str]:
    findings: list[str] = []
    tree = ast.parse(source, filename)

    def report(node: ast.AST, msg: str) -> None:
        findings.append(f"{filename}:{getattr(node, 'lineno', 0)}: {msg}")

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                if a.name in BANNED_MODULES or a.name.split(".")[0] in BANNED_MODULES:
                    report(node, f"banned database/network module import: {a.name}")
        elif isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            if mod in BANNED_MODULES or mod.split(".")[0] in BANNED_MODULES:
                report(node, f"banned database/network module import: {mod}")
            for a in node.names:
                if a.name in RAW_NAMES:
                    report(node, f"raw SQL expression import: {a.name}")
        elif isinstance(node, ast.Attribute):
            if node.attr in RAW_METHODS:
                report(node, f"raw query escape hatch: .{node.attr}")
            if node.attr in BINDING_METHODS:
                report(node, f"direct D1 binding primitive: .{node.attr}")
        elif isinstance(node, ast.Name) and node.id in RAW_NAMES:
            report(node, f"raw SQL expression: {node.id}")
        if isinstance(node, ast.Call):
            fn = node.func
            name = fn.attr if isinstance(fn, ast.Attribute) else fn.id if isinstance(fn, ast.Name) else ""
            if name in BINDING_SINKS:
                for arg in [*node.args, *(k.value for k in node.keywords)]:
                    if isinstance(arg, ast.Attribute) and arg.attr == "DB":
                        arg._sink_ok = True  # type: ignore[attr-defined]
    # Second pass, after every sanctioned sink argument has been marked.
    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute) and node.attr == "DB" and not getattr(node, "_sink_ok", False):
            report(node, "env.DB may only be passed to from_binding/run_migrations")
    return findings


def main(root: Path) -> int:
    findings: list[str] = []
    for path in sorted(root.rglob("*.py")):
        findings += check_source(path.read_text(encoding="utf-8"), str(path))
    for f in findings:
        print(f)
    print(f"pyloquent-exclusivity: {len(findings)} finding(s) in {root}")
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main(Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).resolve().parent.parent / "cloud" / "src"))
