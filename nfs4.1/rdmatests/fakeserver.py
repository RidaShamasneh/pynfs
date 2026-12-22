#!/usr/bin/env python3
"""A fake RPC-over-RDMA server, to test the client's handling of what a real
server will not do on demand.  It uses the client's own ctypes layer
(rpc/rdma_verbs.py), plus the few calls only a server makes.

    fakeserver.py ADDR PORT MODE

Accepts one connection, reads the first request, then, by MODE:

  disconnect  waits a little, then disconnects without answering
  hang        never answers
  credit      answers it with a grant of 1000 credits, then sends a callback
              (a backward CB_NULL) whose credit field is 77, and prints what
              the client replies with

It prints "ready" once it listens, and lines for the test to read.
"""
import ctypes
import os
import struct
import sys
import time
from ctypes import byref, c_char, c_int, c_void_p

_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
sys.path.insert(0, _ROOT)

from rpc import rdma_verbs as verbs

SEND_WRID = 100                 # work request id of sends


def load_server_calls():
    """librdmacm, with the calls only a server makes declared."""
    verbs.load()
    lib = ctypes.CDLL("librdmacm.so.1", use_errno=True)
    for name, args in (("rdma_bind_addr", [c_void_p, c_void_p]),
                       ("rdma_listen", [c_void_p, c_int]),
                       ("rdma_accept", [c_void_p, c_void_p]),
                       ("rdma_get_cm_event", [c_void_p, c_void_p]),
                       ("rdma_ack_cm_event", [c_void_p]),
                       ("rdma_destroy_id", [c_void_p]),
                       ("rdma_destroy_event_channel", [c_void_p])):
        getattr(lib, name).argtypes = args
    return lib


rdmacm = load_server_calls()


def cm_call(name, *args):
    if getattr(rdmacm, name)(*args):
        err = ctypes.get_errno()
        raise OSError(err, "%s: %s" % (name, os.strerror(err)))


def get_request(listener):
    """Wait for a connection request; a Connection for the new CM id."""
    event = c_void_p()
    cm_call("rdma_get_cm_event", listener.ch, byref(event))
    # struct rdma_cm_event starts with: id, listen_id, event
    cm_id = c_void_p.from_address(event.value).value
    etype = c_int.from_address(event.value + 2 * ctypes.sizeof(c_void_p)).value
    cm_call("rdma_ack_cm_event", event)
    if etype != verbs.CM_CONNECT_REQUEST:
        raise OSError("expected a connection request, got event %d" % etype)
    conn = verbs.Connection()
    cm_call("rdma_destroy_id", conn.id)         # it has the new one instead,
    rdmacm.rdma_destroy_event_channel(conn.ch)  # on the listener's channel
    conn.id, conn.ch, conn.cm_fd = cm_id, listener.ch, listener.cm_fd
    conn.ctx = c_void_p.from_address(cm_id).value      # id->verbs
    return conn


addr, port, mode = sys.argv[1], int(sys.argv[2]), sys.argv[3]
listener = verbs.Connection()
local = verbs.sockaddr(addr, port)
cm_call("rdma_bind_addr", listener.id, ctypes.addressof(local))
cm_call("rdma_listen", listener.id, 1)
print("ready", flush=True)
child = get_request(listener)
child.setup_queues(4, 4)
bufs = [verbs.MR(child.pd, 4096, verbs.IBV_ACCESS_LOCAL_WRITE)
        for _ in range(2)]
for wr_id, buf in enumerate(bufs):
    child.post_recv(buf, wr_id)
param = (c_char * verbs.CONN_PARAM_SIZE)()
# no private data; 1 responder resource, initiator depth 1, RNR retry 7
struct.pack_into("=QBBBBBBB", param, 0, 0, 0, 1, 1, 0, 0, 7, 0)
cm_call("rdma_accept", child.id, byref(param))

received = []                   # messages not yet taken


def poll():
    """Take what has completed; True if a send has."""
    sent = False
    for wr_id, status, length in child.poll():
        if status:
            raise OSError("work request %d: status %d" % (wr_id, status))
        if wr_id == SEND_WRID:
            sent = True
        else:
            received.append(bufs[wr_id].read(length))
    time.sleep(0.01)
    return sent


def recv():
    while not received:
        poll()
    return received.pop(0)


def send(msg):
    mr = verbs.MR(child.pd, len(msg), 0)
    mr.write(msg)
    child.post_send(mr, len(msg), SEND_WRID)
    while not poll():
        pass
    mr.close()


request = recv()
xid, _vers, credit, _proc = struct.unpack(">IIII", request[:16])
print("request: credit field %d" % credit, flush=True)

if mode == "disconnect":
    time.sleep(0.3)
    child.disconnect()
elif mode == "hang":
    time.sleep(60)
elif mode == "credit":
    reply = struct.pack(">IIIIII", xid, 1, 0, 0, 0, 0)       # accepted NULL reply
    send(struct.pack(">IIIIIII", xid, 1, 1000, 0, 0, 0, 0) + reply)
    time.sleep(0.5)
    cb_xid = 0x777777            # NFS4_CALLBACK 0x40000000 version 1 proc 0
    call = struct.pack(">IIIIIIIIII", cb_xid, 0, 2, 0x40000000, 1, 0,
                       0, 0, 0, 0)
    send(struct.pack(">IIIIIII", cb_xid, 1, 77, 0, 0, 0, 0) + call)
    answer = recv()
    rxid, _v, grant, proc = struct.unpack(">IIII", answer[:16])
    print("callback reply: xid %#x credit grant %d proc %d" %
          (rxid, grant, proc), flush=True)
    time.sleep(5)
