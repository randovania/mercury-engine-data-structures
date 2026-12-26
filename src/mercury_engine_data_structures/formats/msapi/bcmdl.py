from __future__ import annotations

import construct
from construct.core import (
    Array,
    Bytes,
    Const,
    Construct,
    Flag,
    If,
    IfThenElse,
    Int16ul,
    Int32sl,
    Int32ul,
    Int64ul,
    Pass,
    Peek,
    Rebuild,
    Struct,
)

from mercury_engine_data_structures.base_resource import BaseResource
from mercury_engine_data_structures.common_types import CVectorConstruct, Float, StrId
from mercury_engine_data_structures.formats.msapi.msapi import LinkedList, MsapiAlign, MsapiPointer, StandardModelMsapi
from mercury_engine_data_structures.game_check import Game, is_dread, is_samus_returns, is_sr_or_else


def JointMap(this):
    return Struct("joints" / Array(this.jointmap_count, Int32ul))


def CompressableBuffer(uncompressed, compressed) -> Construct:
    return Struct(
        _gzip_header=Peek(Int32ul),
        buf=IfThenElse(
            # SR never compresses the buffers
            lambda this: is_samus_returns(this) or this._gzip_header != 559903,  # gzip header
            Bytes(uncompressed),
            Bytes(compressed),
        ),
    )


Transform = Struct(
    "position" / CVectorConstruct(3),
    "rotation" / CVectorConstruct(3),
    "scale" / CVectorConstruct(3),
    "matrix" / Float[16],
)

Joint = Struct(
    "transform" / MsapiPointer(Transform),
    "name" / MsapiPointer(StrId),
    "parent_name" / MsapiPointer(StrId, nullable=True),
    "used_for_skinning" / Flag,
    If(is_samus_returns, Const(bytes(7))),
)

VertexInfo = Struct(
    # 0 = position, 1 = normal, 2-4 = texture coordinates, 5 = color, 6 = joint index, 7 = joint weight, 8 = tangent
    "semantic" / Int32ul,
    "start" / Int32ul,  # offset in the buffer. each semantic is stored as its own array
    "data_type" / Const(3, Int16ul),  # 3 = float
    "count" / Int16ul,
    Const(0, Int32ul),
)

IndexData = Struct(
    is_sr_or_else(Const(0, Int32ul), Const(0, Int64ul)),  # pointer?
    Const(2, Int16ul),  # data type?
    Const(1, Int16ul),
    If(is_samus_returns, Const(0, Int32ul)),
    "index_count" / Int32ul,
    "compressed_size" / If(is_dread, Int32ul),
    MsapiAlign(),
    "buffer" / MsapiPointer(lambda this: CompressableBuffer(this.index_count * 2, compressed=this.compressed_size)),
)

VertexData = Struct(
    "ptr1_null" / MsapiPointer(Int64ul, nullable=True),  # always null, seems to be a pointer based on MSR sizes
    "unk1" / Const(0, Int32ul),
    "size" / Int32ul,
    "count" / Int32ul,
    "compressed_size" / If(is_dread, Int32ul),
    "buffer" / MsapiPointer(lambda this: CompressableBuffer(this.size, this.compressed_size)),
    "_info_count" / Rebuild(Int32ul, construct.len_(construct.this.infos)),
    MsapiAlign(),
    "infos" / Array(construct.this._info_count, VertexInfo),
)

# In Dread, all submeshes use a part of the mesh's index buffer. In SR, each submesh has its own.
Submesh = Struct(
    "indices" / If(is_samus_returns, MsapiPointer(IndexData)),
    "skinning_type" / Int32ul,  # 0 = rigid, 1 = one joint per vertex, 2 = weighted
    "index_offset" / If(is_dread, Int32ul),
    "index_count" / If(is_dread, Int32ul),
    "jointmap_count" / Int32ul,
    "jointmap" / MsapiPointer(JointMap, nullable=True),
)

MeshData = Struct(
    "spatial_matrix" / Array(16, Float),
    "mesh_size" / CVectorConstruct(3),
    MsapiAlign(),
    "indices" / If(is_dread, MsapiPointer(IndexData)),
    "vertices" / MsapiPointer(VertexData),
    "submesh_count" / Int32ul,
    MsapiAlign(),
    "submeshes" / MsapiPointer(LinkedList(Submesh)),
    "translation" / CVectorConstruct(3),
)

ShaderParam = Struct(
    "id" / Int32ul,
    "type" / Int32ul,  # 2 = scalar, 4 = vector
    "value" / Float[lambda this: {2: 1, 4: 4}[this.type]],
)

MaterialBin0 = is_sr_or_else(
    Struct(
        "unk1" / Int32ul,
        "unk2" / Float[18],
        "unk3" / CVectorConstruct(4)[3],
        "unk4" / Int32ul[3],
    ),
    Struct(
        Const(0, Int32ul),
        "unk1" / Int32ul,
        "unk2" / Float[18],
        "unk3" / CVectorConstruct(4)[10],
        Const(0, Int32ul),
        Const(1, Int32ul),
        Const(2, Int32ul),
        Const(3, Int32ul),
        Const(4, Int32ul),
        Const(5, Int32ul),
        Const(6, Int32ul),
        Const(7, Int32ul),
        Const(8, Int32ul),
        Const(9, Int32ul),
    ),
)

MaterialBin1 = is_sr_or_else(
    Struct(
        "unk0" / Int32ul,
        "unk1" / Flag[4],
        "unk2" / Int32ul[3],
        "unk3" / Float,
        "unk4" / Int32ul[14],
        Const(255, Int32ul),
        "lookup_texture_name" / MsapiPointer(StrId, nullable=True),
        Const(0, Int32ul),
        "shader_params" / MsapiPointer(LinkedList(ShaderParam)),
        Const(0, Int32ul),
        "unk5" / Int32ul,
    ),
    Struct(
        "unk0" / Flag[9],
        Const(b"\xff\xff\xff"),
        "unk1" / Int32ul[17],
        Const(255, Int32ul),
    ),
)

TextureBin = Struct(
    is_sr_or_else(Const(0, Int32ul), Const(0, Int64ul)),  # pointer?
    "unk1" / Int32sl,
    "scale" / CVectorConstruct(2),
    "rotation" / Float,
    "translation" / CVectorConstruct(2),
    "wrap_u" / Int32ul,
    "wrap_v" / Int32ul,
    "unk2" / Int32ul[6],
)

Material = Struct(
    "name" / MsapiPointer(StrId),
    "path" / MsapiPointer(StrId),
    "prefix" / MsapiPointer(StrId, nullable=True),  # always null in SR
    "bin0" / MaterialBin0,
    "tex1Name" / MsapiPointer(StrId, nullable=True),
    "tex1Data" / MsapiPointer(TextureBin, nullable=True),
    "tex2Name" / MsapiPointer(StrId, nullable=True),
    "tex2Data" / MsapiPointer(TextureBin, nullable=True),
    "tex3Name" / MsapiPointer(StrId, nullable=True),
    "tex3Data" / MsapiPointer(TextureBin, nullable=True),
    "bin1" / MaterialBin1,
)

MeshName = Struct(
    "name" / MsapiPointer(StrId),
    "visible" / Flag,
)

MeshInfo = Struct(
    "mesh" / MsapiPointer(MeshData),
    "material" / MsapiPointer(Material),
    "name" / MsapiPointer(MeshName, nullable=True),
    "visible" / Flag,
    is_sr_or_else(Const(b"\x00\x00\x00"), Const(b"\xff\xff\xff")),
    "unk" / Int32ul,  # always 0 in Dread
)


def JointDeformFlags(this):
    return LinkedList(Struct("_header" / Const(4777532174063007314, Int64ul), "values" / Flag[this.count]))


JointData = Struct(
    "count" / If(is_dread, Rebuild(Int32ul, construct.len_(construct.this.joints.vals))),
    MsapiAlign(),
    "joints" / MsapiPointer(LinkedList(Joint)),
    "deforming_flags" / If(is_dread, MsapiPointer(JointDeformFlags, nullable=True)),
)


ModelVar = Struct(
    "name" / MsapiPointer(StrId),
    "val" / Float,
)

# Only used by SR
Keyframe = Struct(
    "frame" / Float,
    "tangent_in" / Float,
    "tangent_out" / Float,
    "value" / Float,
)

Curve = Struct(
    "_key_count" / Rebuild(Int32ul, lambda this: len(this.keyframes.vals) if this.keyframes else 0),
    Const(16, Int32ul),  # size of a keyframe
    Const(2, Int32ul),
    "start_frame" / Float,
    "start_value" / Float,
    "keyframes" / MsapiPointer(lambda this: Struct("vals" / Keyframe[this._key_count]), nullable=True),
)


def Curves(count: int) -> Construct:
    return Struct("curves" / MsapiPointer(Curve, nullable=True)[count])


MaterialAnimation = Struct(
    "material" / MsapiPointer(Material),
    Const(0, Int32ul),
    "type" / Int32ul,  # 0 = texture coordinates, 1 = color
    "loop" / Int32ul,
    "duration" / Float,  # in frames
    "index" / Int32ul,  # which texture / color is animated
    "curves"
    / IfThenElse(
        construct.this.type == 0,
        Struct(
            "translation" / MsapiPointer(Curves(2), nullable=True),
            "rotation" / MsapiPointer(Curves(1), nullable=True),
            "scale" / MsapiPointer(Curves(2), nullable=True),
        ),
        Struct("color" / MsapiPointer(Curves(4), nullable=True)),
    ),
)

BcmdlHeader = Struct(
    "vertices" / MsapiPointer(LinkedList(VertexData)),
    "indices" / MsapiPointer(LinkedList(IndexData)),
    "meshes" / MsapiPointer(LinkedList(MeshData)),
    "materials" / MsapiPointer(LinkedList(Material)),
    "meshinfos" / MsapiPointer(LinkedList(MeshInfo)),
    "meshnames" / MsapiPointer(LinkedList(MeshName), nullable=True),
    "transforms" / MsapiPointer(LinkedList(Transform)),
    "joints" / MsapiPointer(JointData),
    "variables" / MsapiPointer(LinkedList(ModelVar), nullable=True),
    "material_animations" / If(is_samus_returns, MsapiPointer(LinkedList(MaterialAnimation), nullable=True)),
    "lookup_tables" / If(is_dread, MsapiPointer(Pass, nullable=True)),  # TODO implement Struct9
)


class Bcmdl(BaseResource):
    @classmethod
    def construct_class(cls, target_game: Game) -> Construct:
        if target_game == Game.DREAD:
            return StandardModelMsapi(b"MMDL", "1.58.0", BcmdlHeader, target_game)
        elif target_game == Game.SAMUS_RETURNS:
            return StandardModelMsapi(b"MMDL", "1.39.0", BcmdlHeader, target_game)
        else:
            raise NotImplementedError(f"BCMDL format has not been implemented for game {target_game}")

    def change_material_path(self, mat_name: str, new_path: str) -> None:
        for mat in self.raw.root.materials.vals:
            if mat.name.val == mat_name:
                mat.path.val = new_path
                return

        raise ValueError(
            f"Material name {mat_name} not found in model! "
            "Ensure you are using the material's name rather than its path."
        )
