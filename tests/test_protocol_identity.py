from __future__ import annotations

import os
import unittest

from coredump_pipe_validator.errors import ProtocolError
from coredump_pipe_validator.identity import read_process_start_time_ns, resolve_proc_identity
from coredump_pipe_validator.models import BlockFrame, ProcessIdentity
from coredump_pipe_validator.protocol import (
    CoreSection,
    FrameDecoder,
    build_core_blob,
    compress_segments,
    decode_frame_bytes,
    encode_frame,
    parse_core_blob,
    verify_compressed_segments,
)


class IdentityTests(unittest.TestCase):
    def test_pid_reuse_is_distinguished_by_start_and_boot(self) -> None:
        first = ProcessIdentity(4242, 1_000_000_000, "boot-a", crash_id="one")
        reused = ProcessIdentity(4242, 2_000_000_000, "boot-a", crash_id="two")
        other_boot = ProcessIdentity(4242, 1_000_000_000, "boot-b", crash_id="three")
        self.assertEqual(first.pid, reused.pid)
        self.assertNotEqual(first.process_instance_id, reused.process_instance_id)
        self.assertNotEqual(first.process_instance_id, other_boot.process_instance_id)
        self.assertTrue(first.matches(first.as_dict()))
        self.assertFalse(first.matches(reused.as_dict()))
        self.assertIn("pid4242", first.dump_slug)

    def test_proc_start_time_resolves_current_process(self) -> None:
        start_ns = read_process_start_time_ns(os.getpid())
        self.assertIsNotNone(start_ns)
        assert start_ns is not None
        self.assertGreater(start_ns, 0)
        proc = resolve_proc_identity(os.getpid())
        self.assertTrue(proc.exists)
        self.assertEqual(proc.pid, os.getpid())
        self.assertTrue(proc.boot_id)


class FrameCodecTests(unittest.TestCase):
    def test_frame_roundtrip_and_incremental_decoder(self) -> None:
        identity = ProcessIdentity(7, 123, "boot", crash_id="crash")
        frame = BlockFrame(
            sequence=42,
            kind="section",
            section="stack",
            payload=b"stack-bytes" * 100,
            identity=identity,
            metadata={"chunk": 1},
        )
        wire = encode_frame(frame)
        decoded = decode_frame_bytes(wire)
        self.assertEqual(decoded.sequence, 42)
        self.assertEqual(decoded.kind, "section")
        self.assertEqual(decoded.section, "stack")
        self.assertEqual(decoded.payload, frame.payload)
        self.assertIsNotNone(decoded.identity)
        self.assertEqual(decoded.identity.process_instance_id, identity.process_instance_id)

        decoder = FrameDecoder()
        split = 17
        first = decoder.feed(wire[:split])
        self.assertEqual(first, [])
        frames = decoder.feed(wire[split:])
        self.assertEqual(len(frames), 1)
        decoder.eof()

    def test_bad_crc_and_truncation_raise(self) -> None:
        frame = BlockFrame(sequence=1, kind="session_begin", payload=b"abc")
        wire = bytearray(encode_frame(frame))
        wire[-1] ^= 0xFF
        with self.assertRaises(ProtocolError):
            decode_frame_bytes(bytes(wire))
        with self.assertRaises(ProtocolError):
            decode_frame_bytes(encode_frame(frame)[:-5])


class CoreCodecTests(unittest.TestCase):
    def _identity(self) -> ProcessIdentity:
        return ProcessIdentity(11, 222, "boot", crash_id="core")

    def test_core_sections_roundtrip_and_identity_check(self) -> None:
        identity = self._identity()
        sections = [
            CoreSection("header", {"identity": identity.as_dict()}),
            CoreSection("stack", {"identity": identity.as_dict()}),
            CoreSection("memory_map", {"identity": identity.as_dict()}),
            CoreSection("threads", {"identity": identity.as_dict()}),
        ]
        blob = build_core_blob(sections)
        parsed = parse_core_blob(blob)
        self.assertEqual([section.kind for section in parsed], ["header", "stack", "memory_map", "threads"])

    def test_mixed_identity_core_is_rejected(self) -> None:
        first = self._identity()
        second = ProcessIdentity(11, 333, "boot", crash_id="other")
        sections = [
            CoreSection("header", {"identity": first.as_dict()}),
            CoreSection("stack", {"identity": second.as_dict()}),
            CoreSection("memory_map", {"identity": first.as_dict()}),
            CoreSection("threads", {"identity": first.as_dict()}),
        ]
        blob = build_core_blob(sections)
        parsed = parse_core_blob(blob)
        from coredump_pipe_validator.protocol import assert_sections_belong_to

        with self.assertRaises(ProtocolError):
            assert_sections_belong_to(parsed, first.as_dict())

    def test_compressed_segments_require_contiguous_complete_data(self) -> None:
        blob = b"core-payload-" * 200
        segments = compress_segments(blob, segment_size=256)
        records = [{k: v for k, v in segment.items()} for segment in segments]
        restored = verify_compressed_segments(records, expected_blob_sha256=__import__("hashlib").sha256(blob).hexdigest())
        self.assertEqual(restored, blob)
        with self.assertRaises(ProtocolError):
            verify_compressed_segments(records[:-1], expected_count=len(records))
        truncated = dict(records[0])
        truncated["compressed"] = truncated["compressed"][:-3]
        with self.assertRaises(ProtocolError):
            verify_compressed_segments([truncated])


if __name__ == "__main__":
    unittest.main()
