"""WRITE then READ back data of sizes around the RPC-over-RDMA inline limit.

Over RDMA (RFC 8166) a call that fits the negotiated inline size (1024 to
4096 bytes) goes in one RDMA_MSG.  A bigger WRITE is sent with its data (or the
whole call) in Read chunks, and a bigger READ reply comes through a Write or
Reply chunk.  These tests push data across those boundaries and compare what
comes back, so they are most useful with --rdma, but they are plain NFSv4.1
and also pass over TCP.
"""
import random

from .st_create_session import create_session
from xdrdef.nfs4_const import *
from xdrdef.nfs4_type import channel_attrs4
from .environment import check, fail, create_file, close_file
import nfs_ops
op = nfs_ops.NFS4ops()

KiB = 1024
MiB = 1024 * KiB

# Room left in a request or reply for the COMPOUND, SEQUENCE, PUTFH, WRITE/READ
# headers and RPC and RDMA transport headers.
OVERHEAD = 1024


def _pattern(size, seed):
    """Data that is the same for a given size and seed, and is not periodic,
    so data landing at the wrong offset or in the wrong buffer shows up."""
    if size == 0:
        return b''
    return random.Random(seed).getrandbits(8 * size).to_bytes(size, 'little')


def _big_session(env, size):
    """A session whose channel can carry a request or reply of size bytes.
    The server may give less; the helpers below split I/O by what was given."""
    c = env.c1.new_client(env.testname_for_session)
    attrs = channel_attrs4(0, size + OVERHEAD, size + OVERHEAD,
                           size + OVERHEAD, 128, 8, [])
    sess = c.create_session(fore_attrs=attrs, back_attrs=attrs)
    sess.compound([op.reclaim_complete(False)])
    return sess


def _require(t, sess, request=0, response=0, slots=0):
    """Report unsupported if the server gave the session less than the test
    needs: it may grant less than was asked for (RFC 8881, section 18.36.3).
    request and response are sizes in bytes."""
    chan = sess.fore_channel
    for what, got, need in (("maxrequestsize", chan.maxrequestsize, request),
                            ("maxresponsesize", chan.maxresponsesize,
                             response),
                            ("maxrequests", chan.maxrequests, slots)):
        if got < need:
            t.fail_support("The session has %s %i, the test needs %i" %
                           (what, got, need))


def _write_rest(sess, fh, stateid, offset, data, done, **kwargs):
    """WRITE what is left of data at offset after its first done bytes, in
    requests no bigger than the session allows.  A server may take only part
    of a WRITE (RFC 8881, section 18.32.3), and may give a session a smaller
    request size than asked for (section 18.36.3)."""
    limit = max(1, sess.fore_channel.maxrequestsize - OVERHEAD)
    while done < len(data):
        res = sess.compound([op.putfh(fh), op.write(stateid, offset + done,
                                                    FILE_SYNC4,
                                                    data[done:done + limit])],
                            **kwargs)
        check(res, msg="WRITE of the rest at offset %i" % (offset + done))
        count = res.resarray[-1].switch.switch.count
        if count == 0:
            fail("WRITE at offset %i wrote 0 bytes" % (offset + done))
        done += count


def _read_range(sess, fh, stateid, offset, count, **kwargs):
    """READ count bytes from offset, in as many READs as the server needs (it
    may return fewer than asked for, RFC 8881, section 18.22.3).
    Returns the data, and whether the last READ said eof."""
    limit = max(1, sess.fore_channel.maxresponsesize - OVERHEAD)
    got = []
    eof = False
    left = count
    while left > 0:
        res = sess.compound([op.putfh(fh),
                             op.read(stateid, offset, min(left, limit))],
                            **kwargs)
        check(res, msg="READ of %i bytes at %i" % (min(left, limit), offset))
        r = res.resarray[-1].switch.switch
        eof = r.eof
        if len(r.data) > min(left, limit):
            fail("READ of %i bytes returned %i" % (min(left, limit),
                                                   len(r.data)))
        got.append(r.data)
        offset += len(r.data)
        left -= len(r.data)
        if eof or len(r.data) == 0:
            break
    return b''.join(got), eof


def _write_all(sess, fh, stateid, data):
    """WRITE data from offset 0, in as few WRITEs as the session allows."""
    limit = max(1, sess.fore_channel.maxrequestsize - OVERHEAD)
    off = 0
    while off < len(data):
        piece = data[off:off + limit]
        res = sess.compound([op.putfh(fh),
                             op.write(stateid, off, FILE_SYNC4, piece)])
        check(res)
        count = res.resarray[-1].switch.switch.count
        if count == 0:
            raise AssertionError("WRITE at offset %i wrote 0 bytes" % off)
        off += count


def _read_all(sess, fh, stateid, size):
    """READ size bytes from offset 0, in as few READs as the session allows."""
    limit = max(1, sess.fore_channel.maxresponsesize - OVERHEAD)
    got = []
    off = 0
    while off < size:
        res = sess.compound([op.putfh(fh),
                             op.read(stateid, off, min(limit, size - off))])
        check(res)
        r = res.resarray[-1].switch.switch
        if len(r.data) == 0:
            break
        got.append(r.data)
        off += len(r.data)
        if r.eof:
            break
    return b''.join(got)


def _roundtrip(t, env, size, seed):
    """Create a file, write size bytes, read them back and compare, and also
    check the size the server reports."""
    env.testname_for_session = env.testname(t)
    sess = _big_session(env, size)
    res = create_file(sess, env.testname(t))
    check(res)
    fh = res.resarray[-1].object
    stateid = res.resarray[-2].stateid

    data = _pattern(size, seed)
    _write_all(sess, fh, stateid, data)
    back = _read_all(sess, fh, stateid, size)

    if len(back) != size:
        t.fail("Wrote %i bytes, read back %i" % (size, len(back)))
    if back != data:
        bad = next(i for i in range(size) if back[i] != data[i])
        t.fail("Data of %i bytes differs, first at offset %i" % (size, bad))

    check(close_file(sess, fh, stateid))


def testWrite1K(t, env):
    """WRITE and READ back 1 KiB, about the minimum inline size

    FLAGS: rdmaio all
    CODE: RDMAIO1
    VERS: 1-
    """
    _roundtrip(t, env, 1 * KiB, 1)


def testWrite4K(t, env):
    """WRITE and READ back 4 KiB, over the inline size

    FLAGS: rdmaio all
    CODE: RDMAIO2
    VERS: 1-
    """
    _roundtrip(t, env, 4 * KiB, 2)


def testWrite64K(t, env):
    """WRITE and READ back 64 KiB

    FLAGS: rdmaio all
    CODE: RDMAIO3
    VERS: 1-
    """
    _roundtrip(t, env, 64 * KiB, 3)


def testWrite1M(t, env):
    """WRITE and READ back 1 MiB

    FLAGS: rdmaio all
    CODE: RDMAIO4
    VERS: 1-
    """
    _roundtrip(t, env, 1 * MiB, 4)


def testWriteAroundInline(t, env):
    """WRITE and READ back sizes on both sides of the inline limits,
       where a call stops fitting in one RDMA_MSG

    FLAGS: rdmaio all
    CODE: RDMAIO5
    VERS: 1-
    """
    env.testname_for_session = env.testname(t)
    sess = _big_session(env, 8 * KiB)
    sizes = [1, 511, 512, 513, 900, 1000, 1023, 1024, 1025, 1100, 2000,
             4000, 4095, 4096, 4097, 5000, 8000]
    for n, size in enumerate(sizes):
        name = b"%s.%i" % (env.testname(t), size)
        res = create_file(sess, name)
        check(res)
        fh = res.resarray[-1].object
        stateid = res.resarray[-2].stateid
        data = _pattern(size, 100 + n)
        _write_all(sess, fh, stateid, data)
        back = _read_all(sess, fh, stateid, size)
        if back != data:
            t.fail("Size %i: wrote %i bytes, read back %i and they %s" %
                   (size, size, len(back),
                    "differ" if len(back) == size else "are short"))
        check(close_file(sess, fh, stateid))


def testWriteOffsets(t, env):
    """WRITE 4 KiB at unaligned offsets and READ it back at the same offset,
       so the data is not at the start of the buffer it came in

    FLAGS: rdmaio all
    CODE: RDMAIO6
    VERS: 1-
    """
    env.testname_for_session = env.testname(t)
    sess = _big_session(env, 8 * KiB)
    res = create_file(sess, env.testname(t))
    check(res)
    fh = res.resarray[-1].object
    stateid = res.resarray[-2].stateid

    for n, off in enumerate([0, 1, 3, 4095, 4097, 10000]):
        data = _pattern(4 * KiB, 200 + n)
        _write_rest(sess, fh, stateid, off, data, 0)
        back, _ = _read_range(sess, fh, stateid, off, len(data))
        if back != data:
            t.fail("Data differs after WRITE at offset %i" % off)
    check(close_file(sess, fh, stateid))
