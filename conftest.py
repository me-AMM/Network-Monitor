"""pytest reads this file first. Two things for every test file:

1. testenv: all data goes to a temporary folder, never to your real one.
2. Each file starts clean: an empty data folder, and the program's settings as they were before the first test.
"""
import os
import sys

import pytest

import testenv                      # noqa: F401  (must come before any part of the program is imported)

HERE = os.path.dirname(os.path.abspath(__file__))
PROGRAM = [f[:-3] for f in os.listdir(HERE) if f.endswith(".py") and not f.startswith(("test", "conftest", "benchmark"))]
_start = {}


def _take():
    """Remembers every variable of the program's modules (a copy of lists and dictionaries)."""
    for name in PROGRAM:
        module = sys.modules.get(name)
        if module is not None and name not in _start:
            _start[name] = {k: (v, v.copy() if type(v) in (dict, list, set) else None) for k, v in vars(module).items()}
            app = getattr(module, "app", None)
            if hasattr(app, "config"):
                _start[name]["app.config"] = (app.config, dict(app.config))


def _put_back():
    for name, variables in _start.items():
        module = sys.modules[name]
        for k, (value, content) in variables.items():
            if type(value) is list:
                value[:] = content
            elif content is not None:
                value.clear()
                value.update(content)
            if k != "app.config":
                setattr(module, k, value)


@pytest.fixture(autouse=True, scope="module")
def clean_start():
    _take()
    _put_back()
    testenv.clean()
    yield


@pytest.fixture
def check(subtests):
    """check("what must be true", condition): each one is reported by itself, and a failure does not stop the rest."""
    def one(label, condition):
        with subtests.test(label):
            assert condition, label
    return one
