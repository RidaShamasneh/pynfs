"""
RPC-over-RDMA for the NFSv4.0 client.

The transport itself (RdmaPipe, over librdmacm and libibverbs by way of
ctypes) lives in the top level rpc package of pynfs, which nfs4.1 uses.  This
package is a different one with the same name, with a synchronous client that
reads and writes whole RPC records on a socket.  RdmaSocket gives it that
interface, over an RdmaPipe, so RPCClient needs no other change.

The top level package is loaded from the pynfs source tree under another
name, as pynfs_rdma_rpc, so that it does not get mixed up with this one.  Set
PYNFS_RPC_DIR to the directory of the top level rpc package if it is not
where this file's own tree has it.

NFSv4.0 has no sessions, so nothing tells us how big a reply can be:
every call gets a Reply chunk of REPLY_SIZE, which holds the largest READ
that the usual servers allow.  Write chunks are not used: READ data comes
back through the Reply chunk and a big call goes as a long call, both copied.
"""
import importlib
import logging
import os
import queue
import socket
import struct
import sys
import types

log = logging.getLogger("rpc.rdma")

# Room for the largest READ (1 MiB) and the rest of its reply
REPLY_SIZE = (1 << 20) + 4096

_PACKAGE = "pynfs_rdma_rpc"

_transport = None
_pipe_class = None


def _find_package_dir():
    here = os.path.dirname(os.path.abspath(__file__))
    candidates = [os.environ.get("PYNFS_RPC_DIR"),
                  # <pynfs>/nfs4.0/lib/rpc -> <pynfs>/rpc
                  os.path.join(here, "..", "..", "..", "rpc")]
    candidates += [os.path.join(p, "rpc") for p in sys.path if p]
    for d in candidates:
        if d and os.path.isfile(os.path.join(d, "rdma.py")) and \
                os.path.isfile(os.path.join(d, "rdma_verbs.py")) and \
                os.path.isfile(os.path.join(d, "rpc_const.py")):
            return os.path.abspath(d)
    raise ImportError("RPC-over-RDMA needs the rpc package of the pynfs "
                      "source tree (the one with rdma.py); set "
                      "PYNFS_RPC_DIR to its directory")


def _load():
    """The top level rdma module, loaded once."""
    global _transport
    if _transport is None:
        d = _find_package_dir()
        # Not executing its __init__.py, which imports "rpc" by that name
        # and would find this package instead.  The modules we want only
        # import each other with relative imports.
        package = types.ModuleType(_PACKAGE)
        package.__path__ = [d]
        sys.modules[_PACKAGE] = package
        try:
            _transport = importlib.import_module(_PACKAGE + ".rdma")
        except BaseException:
            for name in [n for n in sys.modules if n.startswith(_PACKAGE)]:
                del sys.modules[name]
            raise
    return _transport


_LOST = object()    # put in the inbox when the connection is gone
_FAILED = object()  # put in the inbox when a call got no usable reply


def _pipe():
    """RdmaPipe with its records going to a queue instead of a handler."""
    global _pipe_class
    if _pipe_class is None:
        transport = _load()

        class Pipe(transport.RdmaPipe):
            def __init__(self, address, inbox):
                # Set first: the event thread starts in the constructor
                self._inbox = inbox
                transport.RdmaPipe.__init__(
                    self, None, address,
                    reply_size=REPLY_SIZE)

            def _dispatch(self, record):
                if struct.unpack_from(">I", record, 4)[0] == 0:
                    # a CALL: nothing is ever called back on this connection
                    # in NFSv4.0 (callbacks use a connection of their own)
                    log.warning("dropping a call from the server")
                    return
                self._inbox.put(bytes(record))

            def _fail(self, xid, error):
                # nothing waits in _pending here: recv_record() raises it
                self._inbox.put((_FAILED, error))

            def _connection_lost(self, reason):
                transport.RdmaPipe._connection_lost(self, reason)
                self._inbox.put((_LOST, reason))

        _pipe_class = Pipe
    return _pipe_class


class RdmaSocket(object):
    """What RPCClient uses of a socket, over an RPC-over-RDMA connection.

    Connects when made.  Failures are socket.error and timeouts are
    socket.timeout, as RPCClient expects.  A call the server answered with
    RDMA_ERROR, or with a reply that can not be used, raises RdmaError:
    sending it again would not help.
    """

    def __init__(self, sockaddr, timeout=None):
        self._sa = sockaddr
        self._timeout = timeout
        self._inbox = queue.Queue()
        self._lost = None
        pipe = _pipe()          # first, so a missing library is not hidden
        try:
            self._pipe = pipe(sockaddr[:2], self._inbox)
        except _load().RdmaError as e:
            raise socket.error("RDMA connection failed: %s" % e)
        if timeout is not None:
            self._pipe.credit_timeout = timeout

    def settimeout(self, timeout):
        self._timeout = timeout
        if timeout is not None:
            self._pipe.credit_timeout = timeout

    def getsockname(self):
        """Our address on the way to the server (the one we would send
        from), which is what the callback address is made from."""
        host, port = self._sa[:2]
        info = socket.getaddrinfo(host, port, 0, socket.SOCK_DGRAM)[0]
        s = socket.socket(info[0], socket.SOCK_DGRAM)
        try:
            s.connect(info[4])
            return s.getsockname()
        finally:
            s.close()

    def send_record(self, data):
        if self._lost is not None:
            raise socket.error(self._lost)
        try:
            self._pipe.push_record(data)
        except _load().RPCTimeout as e:
            raise socket.timeout("RDMA send timed out: %s" % e)
        except (_load().RdmaError, _load().RPCConnectionClosed) as e:
            raise socket.error("RDMA send failed: %s" % e)

    def recv_record(self):
        if self._lost is not None:
            raise socket.error(self._lost)
        try:
            record = self._inbox.get(timeout=self._timeout)
        except queue.Empty:
            raise socket.timeout("timed out")
        if isinstance(record, tuple) and record[0] is _LOST:
            self._lost = "RDMA connection lost: %s" % record[1]
            raise socket.error(self._lost)
        if isinstance(record, tuple) and record[0] is _FAILED:
            raise record[1]
        return record

    def close(self):
        self._pipe.close()
