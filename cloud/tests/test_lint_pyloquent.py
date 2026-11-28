import importlib.util
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("lint_pyloquent", ROOT / "scripts" / "lint_pyloquent.py")
lint = importlib.util.module_from_spec(spec)
spec.loader.exec_module(lint)


@pytest.mark.parametrize(
    "src",
    [
        "import sqlite3",
        "import aiosqlite",
        "from sqlalchemy import create_engine",
        "import httpx",
        "from pyloquent.query.expression import RawExpression",
        "q.where_raw('1=1')",
        "q.select_raw('*')",
        "await schema.statement('DROP TABLE x')",
        "await env.DB.prepare('SELECT 1').run()",
        "await self.env.DB.batch([])",
        "await conn.execute('DELETE FROM alerts')",
        "await conn.fetch_all('SELECT * FROM t')",
        "db = self.env.DB",
        "helper(binding=self.env.DB)",
        "x = RawExpression('now()')",
    ],
)
def test_lint_catches_bypasses(src):
    assert lint.check_source(src), src


@pytest.mark.parametrize(
    "src",
    [
        "db = Database.from_binding(self.env.DB)",
        "await run_migrations(env.DB)",
        "app = App(cfg, binding=self.env.DB, clock=c, verifier=v)",
        "rows = await db.table('alerts').where('id', x).first()",
        "await db.table('t').insert_or_ignore({'a': 1})",
    ],
)
def test_lint_allows_pyloquent_usage(src):
    assert lint.check_source(src) == []


def test_repository_source_passes_lint():
    assert lint.main(ROOT / "cloud" / "src") == 0
