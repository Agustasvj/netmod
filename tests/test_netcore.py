#!/usr/bin/env python3
"""Headless tests for netmod.netcore (no Qt, no network)."""
import sys
import threading
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))
from netmod.netcore import DnsTcpPool, LivenessMonitor, REKEY_LIMIT_BYTES, apply_transport_limits


class FakeChannel:
    def __init__(self, fail_first_use=False):
        self.closed = False
        self.buf = b""
        self.fail_first_use = fail_first_use
        self.uses = 0

    def settimeout(self, t):
        pass

    def sendall(self, data):
        self.uses += 1
        if self.fail_first_use and self.uses == 1:
            raise EOFError("stale")
        qid = data[2:4]
        body = qid + b"\x81\x80" + b"\x00" * 8
        self.buf = len(body).to_bytes(2, "big") + body

    def recv(self, n):
        out, self.buf = self.buf[:n], self.buf[n:]
        return out

    def close(self):
        self.closed = True


QUERY = b"\x12\x34" + b"\x01\x00" + b"\x00" * 8


class TestDnsTcpPool(unittest.TestCase):
    def test_reuses_one_channel_for_many_queries(self):
        opened = []
        pool = DnsTcpPool(lambda d: opened.append(FakeChannel()) or opened[-1])
        for _ in range(20):
            self.assertEqual(pool.query(("1.1.1.1", 53), QUERY)[:2], b"\x12\x34")
        self.assertEqual(len(opened), 1)
        self.assertEqual(pool.reused, 19)

    def test_stale_pooled_channel_is_retried_on_fresh_one(self):
        chans = [FakeChannel(), FakeChannel()]
        it = iter(chans)
        pool = DnsTcpPool(lambda d: next(it))
        pool.query(("1.1.1.1", 53), QUERY)
        chans[0].fail_first_use = True
        chans[0].uses = 0           # next use on the pooled channel raises
        self.assertEqual(pool.query(("1.1.1.1", 53), QUERY)[:2], b"\x12\x34")
        self.assertTrue(chans[0].closed)

    def test_fresh_channel_failure_propagates(self):
        pool = DnsTcpPool(lambda d: FakeChannel(fail_first_use=True))
        with self.assertRaises(EOFError):
            pool.query(("1.1.1.1", 53), QUERY)


class FakeTransport:
    def __init__(self, answers):
        self.answers = answers
        self.active = True

    def is_active(self):
        return self.active

    def global_request(self, kind, data=None, wait=True):
        if not self.answers:
            time.sleep(60)   # black-holed server: never answers
        return None

    def close(self):
        self.active = False


class TestLiveness(unittest.TestCase):
    def test_silent_server_is_dropped(self):
        tr = FakeTransport(answers=False)
        mon = LivenessMonitor(tr, interval=0.05, dead_after=0.3)
        deadline = time.time() + 3
        while tr.active and time.time() < deadline:
            time.sleep(0.05)
        self.assertFalse(tr.active)
        self.assertIn("stopped answering", mon.reason)

    def test_responsive_server_is_kept(self):
        tr = FakeTransport(answers=True)
        mon = LivenessMonitor(tr, interval=0.05, dead_after=0.3)
        time.sleep(1.0)
        mon.stop()
        self.assertTrue(tr.active)


class TestLimits(unittest.TestCase):
    def test_rekey_limit_raised(self):
        class P: REKEY_BYTES = 2 ** 29; REKEY_PACKETS = 2 ** 29
        class T:
            packetizer = P()
            def use_compression(self, v): self.c = v
            def set_keepalive(self, v): self.k = v
        t = T()
        apply_transport_limits(t)
        self.assertEqual(t.packetizer.REKEY_BYTES, REKEY_LIMIT_BYTES)
        self.assertFalse(t.c)
        self.assertEqual(t.k, 15)


if __name__ == "__main__":
    unittest.main()
