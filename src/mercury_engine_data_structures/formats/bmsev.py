from __future__ import annotations

import functools
from typing import TYPE_CHECKING

from construct import (
    Const,
    Construct,
    Float32l,
    Struct,
    Terminated,
)

from mercury_engine_data_structures.base_resource import BaseResource
from mercury_engine_data_structures.common_types import CVector2D, CVector3D, CVector4D, VersionAdapter, make_dict

if TYPE_CHECKING:
    from mercury_engine_data_structures.game_check import Game

# `*_speed`: fade speed when changing presets, 1 / duration in seconds. 0 is instant.
# `transitions`: overrides the speeds when coming from the preset with that name. Always empty in vanilla files.

# Colors are RGB(A)

Fog = Struct(
    "color_speed" / Float32l,
    "color" / CVector4D,  # also used as the clear color
    "range_scale_speed" / Float32l,
    "range_scale" / Float32l,  # scales the fog end distance, clamped to 0.1 - 10.0
    "transitions" / make_dict(Struct("color_speed" / Float32l, "range_scale_speed" / Float32l)),
)

# Ambient color of the fragment lighting. Alpha is unused
Ambient = Struct(
    "color_speed" / Float32l,
    "color" / CVector4D,
    "transitions" / make_dict(Struct("color_speed" / Float32l)),
)

# Color that the standard materials are multiplied with depending on their depth.
# Shader parameter uDepthColorModulate and TEV constant color 3
DepthColor = Struct(
    "color_speed" / Float32l,
    "color" / CVector3D,
    "depth" / Float32l,  # not faded, often -100.0
    "transitions" / make_dict(Struct("color_speed" / Float32l)),
)

# TEV constant color 5, multiplied by the intensity. No vanilla shader uses that constant, so this has no visible effect
ConstantColor = Struct(
    "color_speed" / Float32l,
    "color" / CVector4D,
    "intensity_speed" / Float32l,
    "intensity" / Float32l,  # clamped to 0.0 - 1.0
    "transitions" / make_dict(Struct("color_speed" / Float32l, "intensity_speed" / Float32l)),
)

# Light that follows the player. Colors are always black and the range is always 0 in vanilla files
Light = Struct(
    "color_speed" / Float32l,
    "color_1" / CVector4D,  # diffuse
    "color_2" / CVector4D,  # probably specular 0
    "color_3" / CVector4D,  # probably specular 1
    "range_speed" / Float32l,
    "range" / CVector2D,  # attenuation min and max
    "transitions" / make_dict(Struct("color_speed" / Float32l, "range_speed" / Float32l)),
)

# Shader parameters uHemisphericalLightUp and uHemisphericalLightDown
HemisphericalLight = Struct(
    "up_speed" / Float32l,
    "up" / CVector3D,
    "down_speed" / Float32l,
    "down" / CVector3D,
    "transitions" / make_dict(Struct("up_speed" / Float32l, "down_speed" / Float32l)),
)

# Shader parameter PP_BLOOM_COLOR_FACTOR
Bloom = Struct(
    "color_speed" / Float32l,
    "color" / CVector3D,
    "transitions" / make_dict(Struct("color_speed" / Float32l)),
)

EnvironmentPreset = Struct(
    "fog" / Fog,
    "ambient" / Ambient,
    "depth_color" / DepthColor,
    "constant_color" / ConstantColor,
    "light" / Light,
    "hemispherical_light" / HemisphericalLight,
    "bloom" / Bloom,
)

BMSEV = Struct(
    "magic" / Const(b"MSEV"),
    "version" / VersionAdapter("1.9.0"),
    "presets" / make_dict(EnvironmentPreset),
    Terminated,
).compile()


class Bmsev(BaseResource):
    @classmethod
    @functools.lru_cache
    def construct_class(cls, target_game: Game) -> Construct:
        return BMSEV
