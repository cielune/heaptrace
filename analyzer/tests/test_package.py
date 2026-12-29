"""Test de fumée : le paquet s'importe et ses modules existent (jour 1)."""
import importlib

import pytest

import heaptrace_analyze

MODULES = ["parser", "model", "invariants", "metrics", "analysis", "report", "cli", "html"]


def test_version_and_format():
    assert heaptrace_analyze.__version__
    assert heaptrace_analyze.LOG_FORMAT_VERSION == 1


@pytest.mark.parametrize("name", MODULES)
def test_module_importable(name):
    importlib.import_module(f"heaptrace_analyze.{name}")
