"""Post-commit verification of on-disk dump/manifest pairs."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from .models import ProcessIdentity
from .protocol import (
    FrameDecoder,
    assert_sections_belong_to,
    parse_core_blob,
    verify_compressed_segments,
)


def read_dump_frames(dump_path: str | Path, *, max_payload_bytes: int = 16 * 1024 * 1024):
    decoder = FrameDecoder(max_payload_bytes=max_payload_bytes)
    frames = []
    with open(dump_path, "rb") as stream:
        while True:
            chunk = stream.read(1024 * 1024)
            if not chunk:
                break
            frames.extend(decoder.feed(chunk))
    decoder.eof()
    return frames


def audit_complete_dump(
    dump_path: str | Path,
    manifest_path: str | Path,
    *,
    max_payload_bytes: int = 16 * 1024 * 1024,
) -> dict[str, Any]:
    dump_path = Path(dump_path)
    manifest_path = Path(manifest_path)
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    frames = read_dump_frames(dump_path, max_payload_bytes=max_payload_bytes)
    identity = ProcessIdentity.from_dict(manifest["identity"])
    wire_hash = hashlib.sha256(b"".join(frame.wire or b"" for frame in frames)).hexdigest()
    checks: dict[str, bool] = {}
    checks["manifest_status_complete"] = manifest.get("status") == "complete"
    checks["manifest_schema"] = manifest.get("schema") == "coredump-pipe-manifest/v1"
    checks["records_hash_matches"] = wire_hash == manifest.get("records_sha256")
    checks["all_frames_have_matching_identity"] = all(
        frame.identity is None or identity.matches(frame.identity) for frame in frames
    )
    data_frames = [
        frame for frame in frames if frame.kind in ("section", "compressed_segment")
    ]
    checks["block_count_matches"] = len(data_frames) == int(manifest.get("block_count", -1))

    compressed = [frame for frame in frames if frame.kind == "compressed_segment"]
    if compressed:
        records = []
        for frame in compressed:
            meta = frame.metadata or {}
            records.append(
                {
                    "index": int(meta.get("index", 0)),
                    "compressed": frame.payload,
                    "uncompressed_len": int(meta.get("uncompressed_len", -1)),
                    "crc32": meta.get("crc32"),
                    "sha256": meta.get("sha256"),
                }
            )
        expected_sha = next(
            (frame.metadata.get("blob_sha256") for frame in compressed if frame.metadata.get("blob_sha256")),
            None,
        )
        blob = verify_compressed_segments(
            records,
            expected_blob_sha256=expected_sha,
            max_segment_bytes=max_payload_bytes,
        )
        sections = parse_core_blob(blob)
        by_kind = assert_sections_belong_to(sections, identity.as_dict())
        checks["required_sections_present"] = all(
            kind in by_kind for kind in ("header", "stack", "memory_map", "threads")
        )
        checks["compressed_segments_verifiable"] = True
    else:
        assembled: dict[str, bytes] = {}
        encodings: dict[str, str] = {}
        for frame in data_frames:
            kind = str(frame.section or (frame.metadata or {}).get("section") or "unknown")
            encodings[kind] = str((frame.metadata or {}).get("encoding") or "json")
            assembled[kind] = assembled.get(kind, b"") + frame.payload
        core_sections = []
        for kind, body in assembled.items():
            if encodings.get(kind) == "binary":
                continue
            payload = json.loads(body.decode("utf-8"))
            core_sections.append(type("Section", (), {"kind": kind, "payload": payload})())
        by_kind = assert_sections_belong_to(core_sections, identity.as_dict())
        checks["required_sections_present"] = all(
            kind in by_kind for kind in ("header", "stack", "memory_map", "threads")
        )
        checks["raw_sections_parse"] = True

    checks["dump_and_manifest_exist"] = dump_path.exists() and manifest_path.exists()
    return {
        "dump_path": str(dump_path),
        "manifest_path": str(manifest_path),
        "dump_id": manifest.get("dump_id"),
        "pid": identity.pid,
        "process_instance_id": identity.process_instance_id,
        "collector_generation": manifest.get("collector_generation"),
        "frame_count": len(frames),
        "data_frame_count": len(data_frames),
        "checks": checks,
        "all_passed": all(checks.values()),
    }


def audit_quarantine_file(failure_path: str | Path) -> dict[str, Any]:
    payload = json.loads(Path(failure_path).read_text(encoding="utf-8"))
    return {
        "failure_path": str(failure_path),
        "status": payload.get("status"),
        "complete": payload.get("complete"),
        "reason": payload.get("reason"),
        "dump_id": payload.get("dump_id"),
        "pid": payload.get("pid"),
        "process_instance_id": payload.get("process_instance_id"),
        "collector_generation": payload.get("collector_generation"),
        "explicit_incomplete_marker": payload.get("complete") is False,
        "has_reason": bool(payload.get("reason")),
    }
