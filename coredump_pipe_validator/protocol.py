"""Length-prefixed pipe frame codec and logical core container codec."""

from __future__ import annotations

import json
import struct
import zlib
from dataclasses import dataclass
from typing import Any, BinaryIO

from .errors import ProtocolError
from .models import BlockFrame, canonical_json, crc32_hex, sha256_hex

FRAME_MAGIC = b"CDPF"
FRAME_VERSION = 1
HEADER_STRUCT = struct.Struct(">4sBBHQQII")
HEADER_FIXED_SIZE = HEADER_STRUCT.size

CORE_MAGIC = b"CDCORE1"
TLV_HEADER = struct.Struct(">HI")


def encode_frame(frame: BlockFrame, *, max_header_bytes: int = 64 * 1024) -> bytes:
    header = frame.header_dict()
    header_bytes = canonical_json(header)
    if len(header_bytes) > max_header_bytes:
        raise ProtocolError(f"frame header too large: {len(header_bytes)}")
    payload = frame.payload or b""
    if len(payload) > 0xFFFFFFFF:
        raise ProtocolError("frame payload exceeds 32-bit length field")
    header_crc = zlib.crc32(header_bytes) & 0xFFFFFFFF
    payload_crc = zlib.crc32(payload) & 0xFFFFFFFF
    fixed = HEADER_STRUCT.pack(
        FRAME_MAGIC,
        FRAME_VERSION,
        0,
        len(header_bytes),
        frame.sequence & 0xFFFFFFFFFFFFFFFF,
        len(payload),
        header_crc,
        payload_crc,
    )
    wire = fixed + header_bytes + payload
    frame.wire = wire
    frame.header = header
    return wire


def decode_frame_bytes(wire: bytes) -> BlockFrame:
    if len(wire) < HEADER_FIXED_SIZE:
        raise ProtocolError("short frame header")
    magic, version, _flags, header_len, sequence, payload_len, header_crc, payload_crc = (
        HEADER_STRUCT.unpack_from(wire, 0)
    )
    if magic != FRAME_MAGIC:
        raise ProtocolError("bad frame magic")
    if version != FRAME_VERSION:
        raise ProtocolError(f"unsupported frame version: {version}")
    header_start = HEADER_FIXED_SIZE
    header_end = header_start + header_len
    payload_end = header_end + payload_len
    if payload_end > len(wire):
        raise ProtocolError("truncated frame payload")
    header_bytes = wire[header_start:header_end]
    payload = wire[header_end:payload_end]
    if (zlib.crc32(header_bytes) & 0xFFFFFFFF) != header_crc:
        raise ProtocolError("frame header CRC mismatch")
    if (zlib.crc32(payload) & 0xFFFFFFFF) != payload_crc:
        raise ProtocolError("frame payload CRC mismatch")
    try:
        header = json.loads(header_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ProtocolError(f"invalid frame header JSON: {exc}") from exc
    from .models import ProcessIdentity

    identity_data = header.get("identity")
    identity = ProcessIdentity.from_dict(identity_data) if identity_data else None
    return BlockFrame(
        sequence=int(header.get("sequence", sequence)),
        kind=str(header.get("kind", "unknown")),
        payload=payload,
        identity=identity,
        section=header.get("section"),
        metadata=header.get("metadata", {}),
        wire=wire[:payload_end],
        header=header,
    )


def read_exact(fd: int, size: int) -> bytes:
    chunks: list[bytes] = []
    remaining = size
    while remaining > 0:
        chunk = os_read(fd, remaining)
        if chunk == b"":
            raise EOFError(f"pipe closed after {size - remaining}/{size} bytes")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def os_read(fd: int, size: int) -> bytes:
    import os

    return os.read(fd, size)


def read_frame(fd: int, *, max_payload_bytes: int = 16 * 1024 * 1024) -> BlockFrame:
    fixed = read_exact(fd, HEADER_FIXED_SIZE)
    magic, version, _flags, header_len, sequence, payload_len, _hcrc, _pcrc = (
        HEADER_STRUCT.unpack(fixed)
    )
    if magic != FRAME_MAGIC:
        raise ProtocolError("bad frame magic while reading pipe")
    if version != FRAME_VERSION:
        raise ProtocolError(f"unsupported frame version: {version}")
    if header_len > 64 * 1024:
        raise ProtocolError(f"header too large: {header_len}")
    if payload_len > max_payload_bytes:
        raise ProtocolError(f"payload too large: {payload_len} > {max_payload_bytes}")
    header_bytes = read_exact(fd, header_len) if header_len else b"{}"
    payload = read_exact(fd, payload_len) if payload_len else b""
    return decode_frame_bytes(fixed + header_bytes + payload)


class FrameDecoder:
    """Incremental decoder for byte streams coming from a pipe or socket."""

    def __init__(self, *, max_payload_bytes: int = 16 * 1024 * 1024) -> None:
        self._buffer = bytearray()
        self.max_payload_bytes = max_payload_bytes

    def feed(self, data: bytes) -> list[BlockFrame]:
        self._buffer.extend(data)
        frames: list[BlockFrame] = []
        while True:
            if len(self._buffer) < HEADER_FIXED_SIZE:
                break
            magic, version, _flags, header_len, _seq, payload_len, _hcrc, _pcrc = (
                HEADER_STRUCT.unpack_from(self._buffer, 0)
            )
            if magic != FRAME_MAGIC:
                raise ProtocolError("bad frame magic in stream")
            if version != FRAME_VERSION:
                raise ProtocolError(f"unsupported frame version: {version}")
            if header_len > 64 * 1024 or payload_len > self.max_payload_bytes:
                raise ProtocolError("frame exceeds decoder limits")
            total = HEADER_FIXED_SIZE + header_len + payload_len
            if len(self._buffer) < total:
                break
            wire = bytes(self._buffer[:total])
            del self._buffer[:total]
            frames.append(decode_frame_bytes(wire))
        return frames

    def eof(self) -> None:
        if self._buffer:
            raise ProtocolError(f"truncated frame stream: {len(self._buffer)} unconsumed bytes")


@dataclass(frozen=True)
class CoreSection:
    kind: str
    payload: dict[str, Any]

    def encode(self) -> bytes:
        body = canonical_json(self.payload)
        return TLV_HEADER.pack(_section_code(self.kind), len(body)) + body


def _section_code(kind: str) -> int:
    codes = {"header": 1, "stack": 2, "memory_map": 3, "threads": 4, "memory": 5}
    try:
        return codes[kind]
    except KeyError as exc:
        raise ProtocolError(f"unknown core section kind: {kind}") from exc


def build_core_blob(sections: list[CoreSection]) -> bytes:
    return CORE_MAGIC + b"".join(section.encode() for section in sections)


def parse_core_blob(blob: bytes) -> list[CoreSection]:
    if not blob.startswith(CORE_MAGIC):
        raise ProtocolError("bad core container magic")
    offset = len(CORE_MAGIC)
    sections: list[CoreSection] = []
    code_to_kind = {1: "header", 2: "stack", 3: "memory_map", 4: "threads", 5: "memory"}
    while offset < len(blob):
        if len(blob) - offset < TLV_HEADER.size:
            raise ProtocolError("truncated core section header")
        code, length = TLV_HEADER.unpack_from(blob, offset)
        offset += TLV_HEADER.size
        if offset + length > len(blob):
            raise ProtocolError("core section length exceeds container")
        body = blob[offset : offset + length]
        offset += length
        try:
            payload = json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ProtocolError("invalid core section JSON") from exc
        sections.append(CoreSection(code_to_kind.get(code, f"unknown-{code}"), payload))
    return sections


def assert_sections_belong_to(
    sections: list[CoreSection],
    identity: Any,
    *,
    required: tuple[str, ...] = ("header", "stack", "memory_map", "threads"),
) -> dict[str, dict[str, Any]]:
    """Verify every section carries the exact same process instance."""

    from .models import ProcessIdentity

    expected = ProcessIdentity.from_dict(identity) if isinstance(identity, dict) else identity
    by_kind: dict[str, dict[str, Any]] = {}
    for section in sections:
        payload_identity = section.payload.get("identity") if isinstance(section.payload, dict) else None
        if payload_identity is None:
            raise ProtocolError(f"core section {section.kind!r} has no identity")
        if not expected.matches(payload_identity):
            raise ProtocolError(
                f"section {section.kind!r} belongs to another process instance: "
                f"expected {expected.as_dict()} got {payload_identity}"
            )
        if section.kind in by_kind:
            raise ProtocolError(f"duplicate core section kind: {section.kind}")
        by_kind[section.kind] = section.payload
    missing = [kind for kind in required if kind not in by_kind]
    if missing:
        raise ProtocolError(f"core missing required sections: {missing}")
    return by_kind


def compress_segments(blob: bytes, *, segment_size: int = 4096) -> list[dict[str, Any]]:
    """Compress independently addressable zlib segments.

    Each returned segment can be decompressed and checksummed independently;
    a truncated or missing segment therefore cannot be hidden by a complete
    marker.
    """

    if segment_size <= 0:
        raise ValueError("segment_size must be positive")
    segments: list[dict[str, Any]] = []
    for index, start in enumerate(range(0, len(blob), segment_size)):
        chunk = blob[start : start + segment_size]
        compressed = zlib.compress(chunk, level=6)
        segments.append(
            {
                "index": index,
                "compressed": compressed,
                "compressed_len": len(compressed),
                "uncompressed_len": len(chunk),
                "crc32": crc32_hex(compressed),
                "sha256": sha256_hex(compressed),
            }
        )
    return segments


def verify_compressed_segments(
    segment_records: list[dict[str, Any]],
    *,
    expected_blob_sha256: str | None = None,
    expected_count: int | None = None,
    max_segment_bytes: int = 16 * 1024 * 1024,
) -> bytes:
    if not segment_records:
        raise ProtocolError("no compressed segments")
    if expected_count is not None and len(segment_records) != expected_count:
        raise ProtocolError(
            f"compressed segment count {len(segment_records)} != declared {expected_count}"
        )
    ordered = sorted(segment_records, key=lambda item: int(item["index"]))
    indices = [int(item["index"]) for item in ordered]
    if indices != list(range(len(ordered))):
        raise ProtocolError(f"non-contiguous compressed segment indices: {indices}")
    parts: list[bytes] = []
    for record in ordered:
        compressed = record["compressed"]
        if isinstance(compressed, str):
            import base64

            compressed = base64.b64decode(compressed)
        if len(compressed) > max_segment_bytes:
            raise ProtocolError("compressed segment exceeds byte limit")
        if crc32_hex(compressed) != record.get("crc32"):
            raise ProtocolError(f"compressed segment {record.get('index')} CRC mismatch")
        if sha256_hex(compressed) != record.get("sha256"):
            raise ProtocolError(f"compressed segment {record.get('index')} SHA mismatch")
        try:
            raw = zlib.decompress(compressed)
        except zlib.error as exc:
            raise ProtocolError(f"compressed segment {record.get('index')} is truncated/corrupt: {exc}") from exc
        if len(raw) != int(record.get("uncompressed_len", -1)):
            raise ProtocolError(f"segment {record.get('index')} length mismatch")
        parts.append(raw)
    blob = b"".join(parts)
    if expected_blob_sha256 and sha256_hex(blob) != expected_blob_sha256:
        raise ProtocolError("reassembled core blob SHA mismatch")
    return blob


def write_frame_to_file(stream: BinaryIO, frame: BlockFrame) -> None:
    stream.write(encode_frame(frame))
