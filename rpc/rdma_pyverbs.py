"""
The RDMA layer of the RPC-over-RDMA transport in rdma.py, on pyverbs.

pyverbs (python3-pyverbs, part of rdma-core) is imported when load() is
called, so nothing else depends on it.

What pyverbs does not offer shapes this module:

  * Its connection manager is the synchronous one.  connect() returns when
    the connection is established; the private data the server answers with
    and later connection manager events (disconnect, device removal,
    rejection) can not be read.  The transport therefore uses the smallest
    inline size RFC 8166 allows, and notices a lost connection through the
    completion of a work request that failed.
  * Work requests carry no wr_id.  A queue pair completes its receives in
    the order they were posted, so Connection remembers the wr_ids it was
    given and hands them back in that order.
"""
from __future__ import absolute_import

import collections
import ctypes
import fcntl
import os
from ctypes import c_void_p

# libibverbs enum values (stable ABI)
IBV_ACCESS_LOCAL_WRITE = 1
IBV_ACCESS_REMOTE_WRITE = 2
IBV_ACCESS_REMOTE_READ = 4
IBV_WC_SUCCESS = 0
IBV_WC_WR_FLUSH_ERR = 5
_IBV_WC_SEND = 0
_IBV_WC_RECV = 128
_IBV_QPT_RC = 2
_IBV_SEND_SIGNALED = 2

_pv = None          # the pyverbs modules, filled in by load()


class VerbsError(Exception):
    pass


def load():
    """Import pyverbs; raises VerbsError if it is not installed."""
    global _pv
    if _pv is not None:
        return
    try:
        import pyverbs.cmid as cmid
        import pyverbs.cq as cq
        import pyverbs.mr as mr
        import pyverbs.qp as qp
        import pyverbs.pyverbs_error as err
        from pyverbs.librdmacm_enums import rdma_port_space
    except ImportError as e:
        raise VerbsError("RDMA needs pyverbs (python3-pyverbs, from "
                         "rdma-core): %s" % e)

    class _Modules(object):
        pass
    m = _Modules()
    m.cmid, m.cq, m.mr, m.qp, m.err = cmid, cq, mr, qp, err
    m.PS_TCP = rdma_port_space.RDMA_PS_TCP
    _pv = m


def _wrap(what, exc):
    return VerbsError("%s: %s" % (what, exc))


def _set_nonblocking(fd):
    fcntl.fcntl(fd, fcntl.F_SETFL, fcntl.fcntl(fd, fcntl.F_GETFL) | os.O_NONBLOCK)


def sockaddr(host, port):
    """The address of a server, in the form Connection.resolve() takes"""
    return (host, int(port))


class MR(object):
    """A registered memory region that owns its buffer."""

    def __init__(self, pd, size, access):
        load()
        self.size = size
        try:
            self._mr = _pv.mr.MR(pd, size, access)
        except Exception as e:      # e.g. RLIMIT_MEMLOCK too low
            raise _wrap("registering %d bytes" % size, e)
        self.addr = self._mr.buf
        self.lkey = self._mr.lkey
        self.rkey = self._mr.rkey

    def write(self, data, offset=0):
        if offset + len(data) > self.size:
            raise VerbsError("write past the end of the region")
        self._mr.write(bytes(data), len(data), offset)

    def read(self, length, offset=0):
        if offset + length > self.size:
            raise VerbsError("read past the end of the region")
        return self._mr.read(length, offset)

    def close(self):
        if self._mr is not None:
            mr, self._mr = self._mr, None
            try:
                mr.close()
            except Exception:
                pass


def bytes_address(data):
    """Where the bytes of a bytes object are in memory (CPython keeps them
    where they are for the life of the object)."""
    return ctypes.cast(ctypes.c_char_p(data), c_void_p).value


class PinnedBytes(MR):
    """Part of an existing bytes object, registered where it is, not copied.

    The object is kept alive, and must not change, until close()."""

    def __init__(self, pd, data, offset, length, access):
        load()
        if not isinstance(data, bytes) or offset < 0 or \
                offset + length > len(data):
            raise VerbsError("not a region of a bytes object")
        self.size = length
        self._keep = data
        self.addr = bytes_address(data) + offset
        probe = min(length, 16)         # be sure the address is the data's
        if ctypes.string_at(self.addr, probe) != data[offset:offset + probe]:
            raise VerbsError("can not find the memory of a bytes object")
        try:
            self._mr = _pv.mr.MR(pd, length, access, address=self.addr)
        except Exception as e:
            raise _wrap("registering %d bytes in place" % length, e)
        self.lkey = self._mr.lkey
        self.rkey = self._mr.rkey

    def close(self):
        MR.close(self)
        self._keep = None


class CmEvent(object):
    """What connect() learned: pyverbs does not return the server's private
    data, so there is none."""

    def __init__(self, private_data=None):
        self.private_data = private_data


class Connection(object):
    """One RDMA connection: CM id, PD, one CQ for both queues, and the QP."""

    cm_fd = None        # pyverbs has no connection manager event channel

    def __init__(self):
        load()
        self.cid = self.pd = self.cc = self.cq = None
        self.cc_fd = None
        self._recv_ids = collections.deque()    # wr_ids, in posting order
        self._send_ids = collections.deque()

    def resolve(self, addr, timeout_ms):
        host, port = addr
        try:
            ai = _pv.cmid.AddrInfo(dst=host, dst_service=str(port),
                                   port_space=_pv.PS_TCP)
            self.cid = _pv.cmid.CMID(creator=ai)    # resolves, no QP yet
        except Exception as e:
            raise _wrap("RDMA address resolution of %s:%s" % (host, port), e)
        self.ctx = self.cid.context
        self.pd = self.cid.pd

    def connect(self, private_data, responder_resources, retry=6, rnr_retry=7):
        try:
            param = _pv.cmid.ConnParam(resources=responder_resources,
                                       depth=0, retry=retry,
                                       rnr_retry=rnr_retry)
            if private_data:
                param.set_private_data(private_data)
            self.cid.connect(param)
        except Exception as e:
            raise _wrap("RDMA connect", e)
        return CmEvent(None)

    def disconnect(self):
        if self.cid is not None:
            try:
                self.cid.disconnect()
            except Exception:
                pass

    # ---- queues -----------------------------------------------------------
    def setup_queues(self, max_send_wr, max_recv_wr):
        """Completion channel, one CQ and an RC QP (the PD came with resolve)."""
        try:
            self.cc = _pv.cq.CompChannel(self.ctx)
            self.cc_fd = self.cc.fd
            _set_nonblocking(self.cc_fd)
            self.cq = _pv.cq.CQ(self.ctx, max_send_wr + max_recv_wr + 2,
                                None, self.cc, 0)
            self.arm()
            cap = _pv.qp.QPCap(max_send_wr=max_send_wr,
                               max_recv_wr=max_recv_wr, max_send_sge=1,
                               max_recv_sge=1)
            self.cid.create_qp(_pv.qp.QPInitAttr(qp_type=_IBV_QPT_RC,
                                                 scq=self.cq, rcq=self.cq,
                                                 cap=cap))
        except VerbsError:
            raise
        except Exception as e:
            raise _wrap("creating the RDMA queues", e)

    def arm(self):
        try:
            self.cq.req_notify()
        except Exception as e:
            raise _wrap("ibv_req_notify_cq", e)

    def post_recv(self, mr, wr_id, length=None):
        try:
            self.cid.post_recv(mr._mr, length or mr.size)
        except Exception as e:
            raise _wrap("post_recv", e)
        self._recv_ids.append(wr_id)

    def post_send(self, mr, length, wr_id):
        self._send_ids.append(wr_id)
        try:
            self.cid.post_send(mr._mr, _IBV_SEND_SIGNALED, length)
        except Exception as e:
            self._send_ids.pop()
            raise _wrap("post_send", e)

    def poll(self, max_wcs=16):
        """Completions as (wr_id, status, byte_len); drains the CQ."""
        out = []
        while True:
            try:
                n, wcs = self.cq.poll(max_wcs)
            except Exception as e:
                raise _wrap("ibv_poll_cq", e)
            for wc in wcs[:n]:
                out.append((self._wr_id(wc), wc.status, wc.byte_len))
            if n < max_wcs:
                return out

    def _wr_id(self, wc):
        """The wr_id of a completed work request.

        pyverbs does not carry it.  Receives complete in the order they were
        posted, and so do sends.  A failed work request does not say which
        kind it was reliably; the caller treats any failure as the end of the
        connection.
        """
        if wc.status == IBV_WC_SUCCESS:
            queue = self._recv_ids if wc.opcode == _IBV_WC_RECV \
                else self._send_ids
        else:
            queue = self._send_ids if wc.opcode == _IBV_WC_SEND and \
                self._send_ids else self._recv_ids
        return queue.popleft() if queue else -1

    def completions(self):
        """Handle a completion-channel wakeup: ack it, re-arm, drain the CQ."""
        try:
            self.cc.get_cq_event(self.cq)
            self.cq.ack_events(1)
        except Exception:
            pass                    # nothing there after all (EAGAIN)
        self.arm()                  # before draining, so none is missed
        return self.poll()

    # ---- teardown ----------------------------------------------------------
    def close(self):
        """Free everything, in the order the libraries need."""
        cid, self.cid = self.cid, None
        if cid is not None:
            try:
                cid.close()         # the QP, then the PD and the context
            except Exception:
                pass
        for name in ("cq", "cc"):
            obj = getattr(self, name)
            if obj is not None:
                setattr(self, name, None)
                try:
                    obj.close()
                except Exception:
                    pass
