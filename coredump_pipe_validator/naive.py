"""Deliberately unsafe PID-filename collector used as a negative control.

This module is not a production implementation.  It reproduces the incident
mechanics from the task statement so acceptance checks can prove that the safe
protocol would reject or isolate the same events instead of silently producing
a mixed/false-complete dump.
"""

from __future__ import annotations

import json
import os
import struct
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .models import canonical_json, now_ns

NAIVE_MAGIC = b"NAIVDMP1"
NAIVE_HEADER = struct.Struct(">8sHI")


@dataclass
class NaiveBlock:
    pid: int
    instance_id: str
    collector_generation: int
    section: str
    sequence: int
    payload: bytes

    def encode(self) -> bytes:
        header = canonical_json(
            {
                "pid": self.pid,
                "instance_id": self.instance_id,
                "collector_generation": self.collector_generation,
                "section": self.section,
                "sequence": self.sequence,
            }
        )
        return NAIVE_HEADER.pack(NAIVE_MAGIC, len(header), len(self.payload)) + header + self.payload


@dataclass
class NaiveWriteEvent:
    operation: str
    pid: int
    instance_id: str
    offset: int
    bytes_written: int
    generation: int
    detail: str
    at_ns: int = field(default_factory=now_ns)


class NaiveDumpCollector:
    """A collector that keys files by PID and trusts completion markers."""

    def __init__(self, root: str | Path) -> None:
        self.root = Path(root) / "naive"
        self.root.mkdir(parents=True, exist_ok=True)
        self.events: list[NaiveWriteEvent] = []
        self.last_offset_by_pid: dict[int, int] = {}
        self.complete_markers: list[dict[str, Any]] = []

    def path_for_pid(self, pid: int) -> Path:
        return self.root / f"core-pid-{pid}.dump"

    def append_blocks(self, pid: int, blocks: list[NaiveBlock], *, operation: str) -> Path:
        path = self.path_for_pid(pid)
        offset = path.stat().st_size if path.exists() else 0
        with open(path, "ab") as stream:
            for block in blocks:
                wire = block.encode()
                stream.write(wire)
                self.events.append(
                    NaiveWriteEvent(
                        operation=operation,
                        pid=pid,
                        instance_id=block.instance_id,
                        offset=offset,
                        bytes_written=len(wire),
                        generation=block.collector_generation,
                        detail=f"append {block.section} seq={block.sequence}",
                    )
                )
                offset += len(wire)
        self.last_offset_by_pid[pid] = offset
        return path

    def overwrite_at_old_offset(
        self,
        pid: int,
        old_offset: int,
        blocks: list[NaiveBlock],
        *,
        operation: str = "recovery-old-offset-pwrite",
    ) -> Path:
        path = self.path_for_pid(pid)
        fd = os.open(path, os.O_RDWR | os.O_CREAT, 0o600)
        try:
            offset = old_offset
            for block in blocks:
                wire = block.encode()
                written = os.pwrite(fd, wire, offset)
                if written != len(wire):
                    raise OSError("short pwrite in naive collector")
                self.events.append(
                    NaiveWriteEvent(
                        operation=operation,
                        pid=pid,
                        instance_id=block.instance_id,
                        offset=offset,
                        bytes_written=len(wire),
                        generation=block.collector_generation,
                        detail=f"overwrite {block.section} seq={block.sequence}",
                    )
                )
                offset += len(wire)
        finally:
            os.close(fd)
        return path

    def mark_complete_without_validation(
        self,
        pid: int,
        *,
        instance_id: str,
        generation: int,
        segments_written: int,
        segments_declared: int,
    ) -> Path:
        marker_path = self.root / f"core-pid-{pid}.complete.json"
        marker = {
            "status": "complete",
            "pid": pid,
            "instance_id": instance_id,
            "collector_generation": generation,
            "segments_written": segments_written,
            "segments_declared": segments_declared,
            "validated": False,
            "marked_at_ns": now_ns(),
        }
        marker_path.write_text(json.dumps(marker, indent=2, sort_keys=True), encoding="utf-8")
        self.complete_markers.append(marker)
        return marker_path


def parse_naive_dump(path: str | Path) -> list[dict[str, Any]]:
    data = Path(path).read_bytes()
    records: list[dict[str, Any]] = []
    offset = 0
    while offset < len(data):
        if len(data) - offset < NAIVE_HEADER.size:
            records.append({"parse_error": "truncated header", "offset": offset})
            break
        magic, header_len, payload_len = NAIVE_HEADER.unpack_from(data, offset)
        if magic != NAIVE_MAGIC:
            records.append({"parse_error": "bad magic", "offset": offset})
            break
        header_start = offset + NAIVE_HEADER.size
        header_end = header_start + header_len
        payload_end = header_end + payload_len
        if payload_end > len(data):
            records.append({"parse_error": "truncated record", "offset": offset})
            break
        header = json.loads(data[header_start:header_end].decode("utf-8"))
        records.append(
            {
                **header,
                "offset": offset,
                "payload": data[header_end:payload_end],
            }
        )
        offset = payload_end
    return records


def audit_naive_dump(path: str | Path) -> dict[str, Any]:
    records = parse_naive_dump(path)
    valid = [record for record in records if "parse_error" not in record]
    by_pid: dict[int, set[str]] = {}
    section_instances: dict[str, set[str]] = {}
    for record in valid:
        pid = int(record["pid"])
        instance = str(record["instance_id"])
        section = str(record["section"])
        by_pid.setdefault(pid, set()).add(instance)
        section_instances.setdefault(section, set()).add(instance)
    mixed_pids = {pid: sorted(instances) for pid, instances in by_pid.items() if len(instances) > 1}
    mixed_sections = {
        section: sorted(instances)
        for section, instances in section_instances.items()
        if len(instances) > 1
    }
    parse_errors = [record for record in records if "parse_error" in record]
    return {
        "record_count": len(valid),
        "parse_errors": parse_errors,
        "mixed_pids": mixed_pids,
        "mixed_sections": mixed_sections,
        "has_mixed_process_instances": bool(mixed_pids),
        "has_mixed_section_identity": bool(mixed_sections),
        "corruption_codes": sorted(
            {
                *(["mixed-pid-reuse-merge"] if mixed_pids else []),
                *(["cross-instance-section-splice"] if mixed_sections else []),
                *(["truncated-record"] if parse_errors else []),
            }
        ),
    }


def run_naive_incident(root: str | Path) -> dict[str, Any]:
    collector = NaiveDumpCollector(root)
    pid = 4242
    instance_a = "inst-A-start-1000"
    instance_b = "inst-B-start-2000"

    def block(instance: str, generation: int, section: str, seq: int, text: str) -> NaiveBlock:
        return NaiveBlock(
            pid=pid,
            instance_id=instance,
            collector_generation=generation,
            section=section,
            sequence=seq,
            payload=f"{text}\npid={pid} instance={instance} section={section}".encode("utf-8"),
        )

    # Instance A's first unfinished group reaches the old PID-named file.
    a_group_1 = [
        block(instance_a, 1, "header", 1, "A crash header"),
        block(instance_a, 1, "stack", 2, "A stack frames"),
    ]
    path = collector.append_blocks(pid, a_group_1, operation="instance-a-in-flight")
    old_offset = collector.last_offset_by_pid[pid]

    # Collector restarts; a reused PID is assigned to instance B.  The naive
    # path is still keyed by PID and B's unfinished group is appended.
    b_group_unfinished = [
        block(instance_b, 2, "header", 1, "B crash header after PID reuse"),
        block(instance_b, 2, "threads", 2, "B thread list"),
    ]
    collector.append_blocks(pid, b_group_unfinished, operation="pid-reuse-append")

    # Recovery resumes from the persisted A-era offset and overwrites a region
    # of the same PID file with B-era memory map / stack records.
    overwrite_group = [
        block(instance_b, 2, "memory_map", 3, "B memory mappings"),
        block(instance_b, 2, "stack", 4, "B recovered stack overwrite"),
    ]
    collector.overwrite_at_old_offset(pid, old_offset, overwrite_group)

    # A separate compressed dump has only one of two segments, but the naive
    # completion path writes success anyway.
    partial_pid = 4243
    partial_path = collector.path_for_pid(partial_pid)
    partial_block = block("inst-C-partial", 2, "compressed_segment", 1, "segment-0-only")
    collector.append_blocks(partial_pid, [partial_block], operation="partial-compressed-segment")
    marker_path = collector.mark_complete_without_validation(
        partial_pid,
        instance_id="inst-C-partial",
        generation=2,
        segments_written=1,
        segments_declared=2,
    )

    audit = audit_naive_dump(path)
    partial_audit = audit_naive_dump(partial_path)
    marker = json.loads(marker_path.read_text(encoding="utf-8"))
    observed = {
        "pid_reuse_merged": audit["has_mixed_process_instances"],
        "cross_instance_sections": audit["has_mixed_section_identity"],
        "old_offset_overwrite_events": sum(
            event.operation == "recovery-old-offset-pwrite" for event in collector.events
        ),
        "partial_compressed_marked_complete": (
            marker["status"] == "complete"
            and marker["segments_written"] < marker["segments_declared"]
            and marker["validated"] is False
        ),
        "partial_dump_present_without_quarantine": partial_path.exists()
        and not (collector.root / "quarantine").exists(),
    }
    expected_codes = [
        "mixed-pid-reuse-merge",
        "cross-instance-section-splice",
        "partial-compressed-false-complete",
        "stale-offset-overwrite",
        "unbounded-pid-filename-collision",
    ]
    return {
        "root": str(collector.root),
        "main_dump": str(path),
        "partial_dump": str(partial_path),
        "complete_marker": str(marker_path),
        "audit": audit,
        "partial_audit": partial_audit,
        "events": [event.__dict__ for event in collector.events],
        "complete_markers": collector.complete_markers,
        "observed_failure_modes": observed,
        "expected_failure_codes": expected_codes,
        "negative_control_passes": all(observed.values()),
        "run_id": uuid.uuid4().hex,
    }
