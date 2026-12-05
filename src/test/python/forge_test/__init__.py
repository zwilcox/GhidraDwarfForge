"""Shared helpers for Forge's Python tests."""
from pathlib import Path
from runpy import run_path


# Directly invoked integration drivers import their sibling module. Resolve the
# same source for unittest discovery without adding integration scripts to sys.path.
_loader = Path(__file__).resolve().parents[2] / 'integration/fixture_modules.py'
load_module = run_path(str(_loader))['load_module']
