from __future__ import annotations

from typing import TYPE_CHECKING

import construct
from construct.core import (
    Array,
    Const,
    Construct,
    Container,
    Flag,
    Int32sl,
    Int32ul,
    LazyBound,
    PrefixedArray,
    Struct,
    Switch,
)

from mercury_engine_data_structures.base_resource import BaseResource
from mercury_engine_data_structures.common_types import Float, StrId, VersionAdapter
from mercury_engine_data_structures.formats.property_enum import PropertyEnum
from mercury_engine_data_structures.game_check import is_sr_or_else

if TYPE_CHECKING:
    from mercury_engine_data_structures.game_check import Game

ArgumentCases = {
    "b": Flag,
    "s": StrId,
    "f": Float,
    "u": Int32ul,
    "i": Int32sl,
    "e": StrId,
    "o": Int32ul,
    "v": Array(3, Float),
}

StrKeyArgument = Struct(
    key=StrId,
    val=Switch(
        construct.this.key[0],
        ArgumentCases,
        construct.Error,
    ),
)

CrcKeyArgument = Struct(
    key=PropertyEnum,
    val=Switch(
        construct.this.key[0],
        ArgumentCases,
        construct.Error,
    ),
)

Behavior = Struct(
    type=PropertyEnum,
    args=PrefixedArray(Int32ul, CrcKeyArgument),
    children=PrefixedArray(Int32ul, LazyBound(lambda: Behavior)),
)

BMTRE = Struct(
    _magic=Const(b"BTRE"),
    version=is_sr_or_else(VersionAdapter("1.3.0"), VersionAdapter("1.5.0")),
    args=PrefixedArray(Int32ul, StrKeyArgument),
    behavior=Behavior,
)


class Bmtre(BaseResource):
    @classmethod
    def construct_class(cls, target_game: Game) -> Construct:
        return BMTRE

    # private func to print a line in the pretty printer
    def _pretty_print_line(self, text: str, depth: int) -> None:
        print("    " * depth + text)

    # private func to get a behavior's class name. Dread has a "behaviortree::" namespace, Samus Returns doesn't
    def _behavior_name(self, behavior: Container) -> str:
        return behavior.type.removeprefix("behaviortree::")

    # private func to print a string's type and args
    def _type_and_args_string(self, behavior: Container) -> str:
        res = self._behavior_name(behavior)
        if len(behavior.args) > 0:
            res += " ("
            for arg in behavior.args:
                res += f"{arg.key}={arg.val}, "
            res = res[:-2]  # remove the last comma
            res += ")"
        return res

    # private func to pretty-print a behaviortree element
    def _pretty_print_behavior(self, behavior: Container, depth: int) -> None:
        name = self._behavior_name(behavior)

        # Repeats the behavior of its child regardless of success or failure
        if name == "CRepeat":
            self._pretty_print_line("Repeat behavior:", depth)
            self._pretty_print_behavior(behavior.children[0], depth + 1)

        # if the first child returns success, runs the second child. otherwise runs the third child.
        elif name == "CIf":
            self._pretty_print_line("If:", depth)
            self._pretty_print_behavior(behavior.children[0], depth + 1)
            self._pretty_print_line("Then:", depth)
            self._pretty_print_behavior(behavior.children[1], depth + 1)
            self._pretty_print_line("Else:", depth)
            self._pretty_print_behavior(behavior.children[2], depth + 1)

        # runs children in sequence until one fails, then returns to parent
        elif name == "CSequence":
            self._pretty_print_line("Sequence:", depth)
            for child in behavior.children:
                self._pretty_print_behavior(child, depth + 1)

        # runs children in sequence until one succeeds, then returns to parent
        elif name == "CSelector":
            self._pretty_print_line("Selector:", depth)
            for child in behavior.children:
                self._pretty_print_behavior(child, depth + 1)

        # runs *all* children in parallel until all succeed or one fails.
        # if one fails, it terminates all other children and returns to parent
        elif name == "CParallel":
            self._pretty_print_line("Parallel:", depth)
            for child in behavior.children:
                self._pretty_print_behavior(child, depth + 1)

        else:
            self._pretty_print_line(self._type_and_args_string(behavior), depth)

    # pretty-prints the tree in a more human-readable format
    def print_tree(self) -> None:
        # print global arguments
        if len(self.raw.args) > 0:
            for arg in self.raw.args:
                self._pretty_print_line(f"{arg.key} = {arg.val}", 0)

        # print behaviors
        self._pretty_print_behavior(self.raw.behavior, 0)
