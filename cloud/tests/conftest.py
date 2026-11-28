import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

from support.fake_d1 import FakeD1  # noqa: E402

from db import Database, run_migrations  # noqa: E402


@pytest.fixture
async def d1():
    binding = FakeD1()
    await run_migrations(binding)
    binding.reset_counters()
    return binding


@pytest.fixture
def db(d1):
    return Database.from_binding(d1)
