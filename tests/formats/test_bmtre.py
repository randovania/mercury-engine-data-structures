from __future__ import annotations

import pytest
from tests.test_lib import parse_build_compare_editor

from mercury_engine_data_structures import dread_data, samus_returns_data
from mercury_engine_data_structures.formats.bmtre import Bmtre


@pytest.mark.parametrize("bmtre_path", dread_data.all_files_ending_with(".bmtre"))
def test_compare_dread(dread_tree_100, bmtre_path):
    parse_build_compare_editor(Bmtre, dread_tree_100, bmtre_path)


@pytest.mark.parametrize("bmtre_path", samus_returns_data.all_files_ending_with(".bmtre"))
def test_compare_sr(samus_returns_tree, bmtre_path):
    parse_build_compare_editor(Bmtre, samus_returns_tree, bmtre_path)
