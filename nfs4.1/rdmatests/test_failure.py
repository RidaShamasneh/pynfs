"""Connection loss, credits and unusable replies, against a fake server (needs a
local RDMA address in PYNFS_FAKE_ADDR)."""
import importlib.util
import os
import random
import socket
import struct
import subprocess
import sys
import threading
import time
import unittest
from unittest import mock

from .common import FAKE_ADDR, NO_RDMA, nfs4client, rdma, AuthSys, UID, GID, pipes_of
from rpc.rpc import DeferredData, RPCTimeout

V40_RDMA = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__)))), "nfs4.0", "lib", "rpc", "rdma.py")

FAKE = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                    "fakeserver.py")


@unittest.skipUnless(FAKE_ADDR, "needs PYNFS_FAKE_ADDR=<local RDMA address>")
@unittest.skipIf(NO_RDMA, NO_RDMA)
class FakeServerTest(unittest.TestCase):
    def fake(self, mode):
        """Start a fake server; returns (its process, the port)."""
        port = random.randint(21000, 29999)
        proc = subprocess.Popen([sys.executable, FAKE, FAKE_ADDR, str(port),
                                 mode], stdout=subprocess.PIPE,
                                universal_newlines=True)
        # cleanups run last first: kill it, reap it, close its pipe
        self.addCleanup(proc.stdout.close)
        self.addCleanup(proc.wait)
        self.addCleanup(proc.kill)
        timer = threading.Timer(30, proc.kill)      # never hang the tests
        timer.daemon = True
        timer.start()
        self.addCleanup(timer.cancel)
        self.assertEqual(proc.stdout.readline().strip(), "ready")
        return proc, port

    def client(self, port):
        client = nfs4client.NFS4Client(FAKE_ADDR.encode(), port,
                                       minorversion=1, rdma=True)
        client.set_cred(AuthSys().init_cred(uid=UID, gid=GID, name=b"fake"))
        self.addCleanup(lambda: [p.close() for p in pipes_of(client)])
        return client

    def timed(self, fn):
        start = time.time()
        with self.assertRaises(rdma.RPCConnectionClosed) as caught:
            fn()
        return time.time() - start, str(caught.exception)


class ConnectionLoss(FakeServerTest):
    def test_a_call_waiting_when_the_peer_disconnects_fails_at_once(self):
        _, port = self.fake("disconnect")
        client = self.client(port)
        took, message = self.timed(client.null)
        self.assertLess(took, 10, "should not wait for the 300 s timeout")
        self.assertIn("connection lost", message)
        self.assertFalse(client.c1.is_active())

    def test_a_call_after_the_loss_fails_immediately(self):
        _, port = self.fake("disconnect")
        client = self.client(port)
        self.timed(client.null)
        took, _ = self.timed(client.null)
        self.assertLess(took, 1)

    def test_close_fails_a_call_that_is_waiting(self):
        _, port = self.fake("hang")
        client = self.client(port)
        timer = threading.Timer(0.5, client.c1.close)
        timer.start()
        self.addCleanup(timer.cancel)
        took, message = self.timed(client.null)
        self.assertLess(took, 10)
        self.assertIn("closed", message)


class Credits(FakeServerTest):
    def test_the_forward_window_is_the_servers_grant_capped_by_our_buffers(
            self):
        proc, port = self.fake("credit")
        pipe = self.client(port).c1
        self.assertEqual(pipe._credits, 1)              # until the server says
        pipe._handler.null()
        self.assertEqual(pipe._credits, pipe._fwd_slots)    # 1000 granted
        self.assertLess(pipe._fwd_slots, pipe._recv_slots)

        # the fake now calls us with 77 in the credit field of its Call;
        # that is not a grant for our calls
        request, callback = proc.stdout.readline(), proc.stdout.readline()
        self.assertIn("credit field %d" % pipe._fwd_slots, request)
        self.assertIn("credit grant %d" % pipe._back_slots, callback)
        self.assertEqual(pipe._credits, pipe._fwd_slots)


def a_call(xid, size=40):
    """A CALL record, as far as the transport looks into one."""
    return struct.pack(">II", xid, 0) + b"\0" * (size - 8)


def a_reply_header(xid, proc):
    return struct.pack(">IIII", xid, 1, 4, proc)


class Pipes(FakeServerTest):
    """An RdmaPipe on its own, to a server that never answers."""
    def pipe(self):
        _, port = self.fake("hang")
        pipe = rdma.RdmaPipe(None, (FAKE_ADDR, port))
        self.addCleanup(pipe.close)
        return pipe

    def finishes(self, fn, within=10):
        """What fn raised (None if nothing); fails if it does not return."""
        raised = []

        def run():
            try:
                fn()
            except Exception as e:
                raised.append(e)
        thread = threading.Thread(target=run, daemon=True)
        thread.start()
        thread.join(within)
        self.assertFalse(thread.is_alive(), "still blocked")
        return raised[0] if raised else None


class NoReply(Pipes):
    def test_a_call_that_can_not_get_a_credit_times_out(self):
        pipe = self.pipe()
        pipe.credit_timeout = 1
        pipe.push_record(a_call(1))             # holds the only credit
        error = self.finishes(lambda: pipe.push_record(a_call(2)))
        self.assertIsInstance(error, RPCTimeout)
        self.assertEqual(list(pipe._pending_calls), [1])
        self.assertTrue(pipe.is_active())

    def test_the_credit_is_checked_again_after_waiting_for_memory(self):
        pipe = self.pipe()
        pipe.credit_timeout = 1
        pipe.push_record(a_call(1))
        pipe._credits = 2
        get_mr = pipe._get_mr
        tried = []

        def no_memory_once(size, shrink=False):
            if tried:
                return get_mr(size, shrink)
            tried.append(size)
            pipe._credits = 1           # the grant shrinks while we wait
            return None
        pipe._get_mr = no_memory_once
        error = self.finishes(lambda: pipe.push_record(a_call(2)))
        self.assertIsInstance(error, RPCTimeout)
        self.assertEqual(list(pipe._pending_calls), [1])


class LossWhileRegistering(Pipes):
    """The connection drops just as the call's memory is being registered."""
    def drop(self, pipe, seen):
        """Lose the connection, give teardown a chance, note the PD."""
        lose = threading.Thread(target=pipe._connection_lost,
                                args=("injected",))
        lose.start()
        lose.join(1)
        pipe._thread.join(1)
        seen.append(pipe._conn.pd)
        if pipe._conn.pd is None:       # registering now would crash
            raise AssertionError("the PD was freed under us")

    def check(self, pipe, seen, send):
        pipe._pending[1] = DeferredData()
        error = self.finishes(send)
        self.assertEqual(len(seen), 1)
        self.assertIsNotNone(seen[0], "the PD was freed under us")
        pipe._thread.join(5)
        self.assertIsNone(pipe._conn.pd)        # and it is freed afterwards
        # The loss has to wait for the registration, so the call may or may
        # not get sent first: either way its caller is told
        if error is None:
            with self.assertRaises(rdma.RPCConnectionClosed):
                pipe.listen(1, timeout=1)
        else:
            self.assertIsInstance(error, rdma.RPCConnectionClosed)

    def test_a_long_call(self):
        pipe = self.pipe()
        chunk_mr, seen = pipe._chunk_mr, []

        def hook(size, access):
            if access == rdma.verbs.IBV_ACCESS_REMOTE_READ:
                self.drop(pipe, seen)
            return chunk_mr(size, access)
        pipe._chunk_mr = hook
        self.check(pipe, seen, lambda: pipe.push_record(a_call(1, 20000)))

    def test_write_data_sent_in_place(self):
        pipe = self.pipe()
        pinned, seen = rdma.verbs.PinnedBytes, []

        def hook(*args):
            self.drop(pipe, seen)
            return pinned(*args)
        with mock.patch.object(rdma.verbs, "PinnedBytes", hook):
            self.check(pipe, seen, lambda: pipe.push_record(
                a_call(1), write_detached=(40, b"d" * 40000)))


class UnusableReplies(Pipes):
    def answer(self, proc, body):
        """The exception the caller gets for this reply."""
        pipe = self.pipe()
        pipe._pending[1] = DeferredData()
        pipe.push_record(a_call(1))
        with self.assertRaises(rdma.RdmaError):
            pipe._handle_message(a_reply_header(1, proc) + body)
        with self.assertRaises(rdma.RdmaError) as caught:
            pipe.listen(1, timeout=1)
        return str(caught.exception)

    def test_nomsg_without_a_reply_chunk(self):
        self.assertIn("Reply chunk", self.answer(rdma.RDMA_NOMSG, b"\0" * 12))

    def test_an_unknown_proc(self):
        self.assertIn("proc 9", self.answer(9, b"\0" * 12))

    def test_truncated_chunk_lists(self):
        self.assertIn("truncated", self.answer(rdma.RDMA_MSG, b"\0" * 4))


class Version40(Pipes):
    """The socket the NFSv4.0 client uses."""
    def socket(self):
        spec = importlib.util.spec_from_file_location("v40_rdma", V40_RDMA)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        _, port = self.fake("hang")
        sock = module.RdmaSocket((FAKE_ADDR, port), timeout=2)
        self.addCleanup(sock.close)
        return module, sock

    def test_rdma_error_is_reported_at_once(self):
        module, sock = self.socket()
        sock.send_record(a_call(7))
        sock._pipe._handle_message(a_reply_header(7, rdma.RDMA_ERROR) +
                                   struct.pack(">I", 2))        # ERR_CHUNK
        # its own copy of the transport, so its own RdmaError; not an OSError,
        # which RPCClient would answer by sending the call again
        with self.assertRaises(module._load().RdmaError) as caught:
            sock.recv_record()
        self.assertIn("RDMA_ERROR 2", str(caught.exception))

    def test_waiting_for_a_credit_is_a_socket_timeout(self):
        _, sock = self.socket()
        sock.send_record(a_call(1))
        error = self.finishes(lambda: sock.send_record(a_call(2)))
        self.assertIsInstance(error, socket.timeout)
