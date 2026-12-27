from __future__ import annotations

import json
import sys

import pytest
from tools import filter_file_names

from mercury_engine_data_structures.formats import Toc
from mercury_engine_data_structures.game_check import Game


@pytest.mark.parametrize(("game", "prefix"), [(Game.SAMUS_RETURNS, "sr"), (Game.DREAD, "dread")])
def test_filter_file_names(tmp_path, monkeypatch, game, prefix):
    monkeypatch.setattr(filter_file_names, "__file__", str(tmp_path / "tools" / "filter_file_names.py"))
    names_file = tmp_path / "src" / "mercury_engine_data_structures" / f"{prefix}_resource_names.json"
    names_file.parent.mkdir(parents=True)
    existing = {"crc": game.hash_asset("keep.lua"), "versions": ["1.0.0"]}
    names_file.write_text(json.dumps({"keep.lua": existing, "remove.lua": {"crc": game.hash_asset("remove.lua")}}))

    candidates = tmp_path / "candidates.txt"
    candidates.write_text("keep.lua\nnew.lua\nunknown.lua\n")
    new_id = game.hash_asset("new.lua")
    toc_file = tmp_path / Toc.system_files_name()
    toc_file.parent.mkdir()
    toc_file.write_bytes(Toc.construct_class(game).build({"files": {existing["crc"]: 1, new_id: 2}}))
    monkeypatch.setattr(
        sys, "argv", ["filter_file_names", "--game", game.name, "--possible-new-paths", str(candidates), str(tmp_path)]
    )

    filter_file_names.main()

    assert json.loads(names_file.read_text()) == {"keep.lua": existing, "new.lua": {"crc": new_id}}
