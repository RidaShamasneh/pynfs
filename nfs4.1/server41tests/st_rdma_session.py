"""Sessions over RPC-over-RDMA: the reply cache, reconnecting, trunking.

A session outlives the connections it is used on (RFC 8881, section 2.10).
Over RDMA that touches the transport in ways plain I/O does not:

- A reply kept in the reply cache is sent again for a retried request.  If
  it is too big to go inline, it has to go through the Reply chunk or Write
  chunk of the retry: new buffers, not those of the first call.
- A request may be cut off when its connection is lost, for instance while
  the server is still pulling the data of a WRITE from the client's memory.
  The client connects again, binds the new connection to the session with
  BIND_CONN_TO_SESSION, and retries on the same slot with the same sequence
  id; the server answers it once, whether or not the first one ran.
- Two connections can carry the same session at once (trunking), each with
  its own chunks, and the session goes on when one of them is lost.

They are plain NFSv4.1 and also pass over TCP; they are meant for --rdma.
The tests that lose a connection do it on a client of their own, not on
the one the other tests use.
"""
import socket
import threading
import time
import nfs4client
from xdrdef.nfs4_const import *
from xdrdef.nfs4_type import channel_attrs4, createtype4
from .environment import check, create_file, close_file
from .st_rdma_io import _pattern, KiB, OVERHEAD
from .st_rdma_reply import _make_dir, _remove_dir
import nfs4lib
import nfs_ops
op = nfs_ops.NFS4ops()

# A reply bigger than this does not fit inline whatever the inline size
# (RFC 8166 default 1024, Linux 4096)
INLINE_MAX = 4096

# The replay tests need the server to keep replies of this size in its reply
# cache: a READ of READ_COUNT and a READDIR of some READDIR_ENTRIES long names
REPLAY_SIZE = 64 * KiB
CACHED_NEEDED = 12 * KiB
READ_COUNT = 8 * KiB
READDIR_ENTRIES = 48

# How many times, and how long apart, to retry a request the server answers
# with NFS4ERR_DELAY (it may still be busy with the request that was cut off)
DELAY_TRIES = 20
DELAY_WAIT = 0.5


def _session(client, size, cached=None, requests=8):
    """A session whose fore channel can carry requests and replies of size
    bytes, and keeps replies of that size in its reply cache (the server
    may give less of each)."""
    if cached is None:
        cached = size + OVERHEAD
    fore = channel_attrs4(0, size + OVERHEAD, size + OVERHEAD, cached,
                          128, requests, [])
    back = channel_attrs4(0, 8192, 8192, 8192, 128, 8, [])
    sess = client.create_session(fore_attrs=fore, back_attrs=back)
    sess.compound([op.reclaim_complete(False)])
    return sess


def _own_transport(env):
    """An NFS4Client of the test's own, over RDMA when the tests run over
    RDMA, so that its connections can be lost without harm to the others."""
    opts = env.opts
    c = nfs4client.NFS4Client(opts.server, opts.port, opts.minorversion,
                              secure=opts.secure,
                              rdma=getattr(opts, 'rdma', False))
    c.set_cred(env.cred1)
    c.homedir = env.c1.homedir
    return c


def _is_rdma(pipe):
    return type(pipe).__name__ == "RdmaPipe"


def _drop(pipe):
    """Lose the connection, as if the network went away."""
    if _is_rdma(pipe):
        pipe.close()
        return
    # A TCP pipe is written by the polling loop: let the call go out first,
    # so that the loop does not write to a socket that is shut down
    deadline = time.time() + 5
    while (pipe._write_queue or pipe._write_buf) and time.time() < deadline:
        time.sleep(0.01)
    try:
        pipe._s.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass


def _close_transport(c, pipes):
    for pipe in pipes:
        try:
            _drop(pipe)
        except Exception:
            pass
    try:
        c.stop()
    except Exception:
        pass


def _bind(t, c, sess, pipe, direction, what):
    """BIND_CONN_TO_SESSION on pipe; checks the result."""
    res = c.compound([op.bind_conn_to_session(sess.sessionid, direction,
                                              False)], pipe=pipe)
    check(res, msg="BIND_CONN_TO_SESSION of %s" % what)
    r = res.resarray[0]
    if r.bctsr_sessid != sess.sessionid:
        t.fail("BIND_CONN_TO_SESSION of %s returned another session" % what)
    want = {CDFC4_FORE: (CDFS4_FORE,),
            CDFC4_FORE_OR_BOTH: (CDFS4_FORE, CDFS4_BOTH)}[direction]
    if r.bctsr_dir not in want:
        t.fail("BIND_CONN_TO_SESSION of %s: the connection is not bound "
               "for the fore channel (dir %i)" % (what, r.bctsr_dir))
    if r.bctsr_use_conn_in_rdma_mode:
        t.fail("BIND_CONN_TO_SESSION of %s: the server wants RDMA mode, "
               "which the client did not ask for" % what)


def _first_difference(a, b):
    return next((i for i in range(min(len(a), len(b))) if a[i] != b[i]),
                min(len(a), len(b)))


def _replay_setup(t, env):
    """A client with a session that caches big replies, and a second session
    of the same client to change things between a call and its replay
    (on other slots than those of the first session)."""
    client = env.c1.new_client(env.testname(t))
    sess = _session(client, REPLAY_SIZE)
    cached = sess.fore_channel.maxresponsesize_cached
    if cached < CACHED_NEEDED:
        t.fail_support("The server caches replies of at most %i bytes; a "
                       "replay of a reply that does not fit inline needs "
                       "%i" % (cached, CACHED_NEEDED))
    other = client.create_session()
    other.compound([op.reclaim_complete(False)])
    return sess, other, cached


def _check_cached(t, res, what, cached):
    """The first call of a replay test, with cache_this: a server that will
    not keep such a reply says so with NFS4ERR_REP_TOO_BIG_TO_CACHE"""
    if res.status == NFS4ERR_REP_TOO_BIG_TO_CACHE:
        t.fail_support("The server does not keep %s replies in its reply "
                       "cache (NFS4ERR_REP_TOO_BIG_TO_CACHE, though the "
                       "reply is within the %i bytes it agreed to cache)"
                       % (what, cached))
    check(res, msg=what)


def testReplayBigRead(t, env):
    """A cached READ reply too big to go inline is replayed through the
    chunks of the retry, with the data of the first call

    FLAGS: rdmasession all
    CODE: RDMASESS1
    VERS: 1-
    """
    sess, other, cached = _replay_setup(t, env)
    res = create_file(sess, env.testname(t))
    check(res)
    fh = res.resarray[-1].object
    stateid = res.resarray[-2].stateid

    first = _pattern(READ_COUNT, 11)
    check(sess.compound([op.putfh(fh),
                         op.write(stateid, 0, FILE_SYNC4, first)]),
          msg="WRITE")
    ops = [op.putfh(fh), op.read(stateid, 0, READ_COUNT)]
    res1 = sess.compound(ops, cache_this=True)
    _check_cached(t, res1, "READ", cached)
    data1 = res1.resarray[-1].switch.switch.data
    if data1 != first:
        t.fail("READ of %i bytes returned other data (first difference at "
               "offset %i)" % (READ_COUNT, _first_difference(data1, first)))

    # New data, written on another session: a READ that ran again would
    # return it, a replay from the cache returns what the first one did
    check(other.compound([op.putfh(fh),
                          op.write(stateid, 0, FILE_SYNC4,
                                   _pattern(READ_COUNT, 12))]),
          msg="WRITE on the other session")

    res2 = sess.compound(ops, cache_this=True, seq_delta=0)
    check(res2, msg="Replay of the READ")
    data2 = res2.resarray[-1].switch.switch.data
    if data2 != data1:
        if data2 == _pattern(READ_COUNT, 12):
            t.fail("The replay returned the new data: the READ ran again "
                   "instead of coming from the reply cache")
        t.fail("The replay returned %i bytes that differ from the %i of the "
               "first reply (first difference at offset %i)" %
               (len(data2), len(data1), _first_difference(data2, data1)))
    check(close_file(sess, fh, stateid))


def testReplayBigReaddir(t, env):
    """A cached READDIR reply too big to go inline is replayed through the
    Reply chunk of the retry, with the entries of the first call

    FLAGS: rdmasession all
    CODE: RDMASESS2
    VERS: 1-
    """
    sess, other, cached = _replay_setup(t, env)
    fh, name, names = _make_dir(env, t, sess, READDIR_ENTRIES)
    added = []
    try:
        maxcount = min(cached, REPLAY_SIZE) - OVERHEAD
        ops = [op.putfh(fh),
               op.readdir(0, b'', maxcount, maxcount,
                          nfs4lib.list2bitmap([FATTR4_TYPE]))]
        res1 = sess.compound(ops, cache_this=True)
        _check_cached(t, res1, "READDIR", cached)
        entries1 = [e.name for e in res1.resarray[-1].reply.entries]
        size = sum(len(n) + 24 for n in entries1)
        if size <= INLINE_MAX:
            t.fail_support("READDIR returned only %i entries (about %i "
                           "bytes): not enough for a reply that does not "
                           "fit inline" % (len(entries1), size))

        # A new entry, made on another session: a READDIR that ran again
        # would list it, a replay from the cache does not
        new = b"added_by_the_other_session"
        res = other.compound([op.putfh(fh),
                              op.create(createtype4(NF4DIR), new,
                                        {FATTR4_MODE: 0o755})])
        check(res, msg="CREATE on the other session")
        added.append(new)

        res2 = sess.compound(ops, cache_this=True, seq_delta=0)
        check(res2, msg="Replay of the READDIR")
        entries2 = [e.name for e in res2.resarray[-1].reply.entries]
        if new in entries2:
            t.fail("The replay lists an entry made after the first call: "
                   "the READDIR ran again instead of coming from the reply "
                   "cache")
        if entries2 != entries1:
            t.fail("The replay lists %i entries, the first reply %i, or "
                   "not in the same order" % (len(entries2), len(entries1)))
    finally:
        _remove_dir(sess, fh, name, names + added)


# Attributes whose values add up to a reply that does not fit inline when
# asked for many times in one COMPOUND
GETATTR_ATTRS = [FATTR4_TYPE, FATTR4_CHANGE, FATTR4_SIZE, FATTR4_FSID,
                 FATTR4_FILEID, FATTR4_MODE, FATTR4_NUMLINKS, FATTR4_OWNER,
                 FATTR4_OWNER_GROUP, FATTR4_SPACE_USED, FATTR4_TIME_ACCESS,
                 FATTR4_TIME_METADATA, FATTR4_TIME_MODIFY]
GETATTR_COUNT = 40


def _reply_size(res):
    """How many bytes the results take in the reply"""
    p = nfs4lib.FancyNFS4Packer()
    p.pack_COMPOUND4res(res)
    return len(p.get_buffer())


def testReplayBigGetattrs(t, env):
    """A cached reply of many GETATTRs, too big to go inline, is replayed
    through the Reply chunk of the retry, with the values of the first call

    FLAGS: rdmasession all
    CODE: RDMASESS5
    VERS: 1-
    """
    sess, other, cached = _replay_setup(t, env)
    res = create_file(sess, env.testname(t))
    check(res)
    fh = res.resarray[-1].object
    stateid = res.resarray[-2].stateid

    bitmap = nfs4lib.list2bitmap(GETATTR_ATTRS)
    ops = [op.putfh(fh)] + [op.getattr(bitmap)] * GETATTR_COUNT
    res1 = sess.compound(ops, cache_this=True)
    _check_cached(t, res1, "GETATTR", cached)
    size = _reply_size(res1)
    if size <= INLINE_MAX:
        t.fail_support("%i GETATTRs make a reply of only %i bytes, which "
                       "fits inline" % (GETATTR_COUNT, size))
    attrs1 = [r.obj_attributes for r in res1.resarray[1:]]
    if attrs1[0].get(FATTR4_SIZE) != 0:
        t.fail("The new file has size %r, not 0" % attrs1[0].get(FATTR4_SIZE))

    # A new size, set on another session: GETATTRs that ran again would
    # show it, a replay from the cache does not
    res = other.compound([op.putfh(fh),
                          op.setattr(stateid, {FATTR4_SIZE: 12345})])
    check(res, msg="SETATTR of the size on the other session")

    res2 = sess.compound(ops, cache_this=True, seq_delta=0)
    check(res2, msg="Replay of the GETATTRs")
    attrs2 = [r.obj_attributes for r in res2.resarray[1:]]
    if any(a.get(FATTR4_SIZE) == 12345 for a in attrs2):
        t.fail("The replay shows the size set after the first call: the "
               "GETATTRs ran again instead of coming from the reply cache")
    # (the decoded fsid4 and nfstime4 values do not compare with ==)
    if repr(attrs2) != repr(attrs1):
        t.fail("The replay returned other attributes than the first reply")
    check(close_file(sess, fh, stateid))


def _retry_write(t, c, sess, slot, fh, stateid, data):
    """Send again, on the same slot and with the same sequence id, a WRITE
    whose reply never came.  Returns the result of the WRITE."""
    seqid = slot.get_seqid(1)
    for i in range(DELAY_TRIES):
        seq = op.sequence(sess.sessionid, seqid, slot.id, slot.id, True)
        res = c.compound([seq, op.putfh(fh),
                          op.write(stateid, 0, FILE_SYNC4, data)])
        if res.status != NFS4ERR_DELAY:
            break
        time.sleep(DELAY_WAIT)
    slot.finish_call(res.resarray[0])
    check(res, msg="Retry of the WRITE of %i bytes on the new connection" %
          len(data))
    return res.resarray[-1]


def testRetryWriteAfterReconnect(t, env):
    """A WRITE cut off by the loss of its connection is retried, on the same
    slot, over a new connection bound with BIND_CONN_TO_SESSION

    FLAGS: rdmasession all
    CODE: RDMASESS3
    VERS: 1-
    """
    c = _own_transport(env)
    pipes = [c.c1]
    try:
        client = c.new_client(env.testname(t))
        sess = _session(client, 1024 * KiB)
        res = create_file(sess, env.testname(t))
        check(res)
        fh = res.resarray[-1].object
        stateid = res.resarray[-2].stateid
        limit = sess.fore_channel.maxrequestsize - OVERHEAD

        # an inline (or long) call, and one with the data in a Read chunk
        for seed, size in enumerate((3000, 300000)):
            size = min(size, limit)
            data = _pattern(size, 20 + seed)
            # Send the WRITE and lose the connection right away: the server
            # may not have it, may be reading its data, or may have done it
            slot = sess.compound_async([op.putfh(fh),
                                        op.write(stateid, 0, FILE_SYNC4,
                                                 data)],
                                       cache_this=True)
            _drop(c.c1)

            c.c1 = c.connect(c.server_address)
            pipes.append(c.c1)
            _bind(t, c, sess, c.c1, CDFC4_FORE_OR_BOTH, "the new connection")

            w = _retry_write(t, c, sess, slot, fh, stateid, data)
            if w.switch.switch.count != size:
                t.fail("The retried WRITE of %i bytes wrote %i" %
                       (size, w.switch.switch.count))
            res = sess.compound([op.putfh(fh), op.read(stateid, 0, size)])
            check(res, msg="READ after the retried WRITE of %i bytes" % size)
            back = res.resarray[-1].switch.switch.data
            if back != data:
                t.fail("After the retried WRITE of %i bytes, READ returned "
                       "%i bytes that differ at offset %i" %
                       (size, len(back), _first_difference(back, data)))
        check(close_file(sess, fh, stateid))
    finally:
        _close_transport(c, pipes)


def _io_on(sess, pipe, fh, stateid, offset, data, results, index):
    """WRITE data at offset and READ it back, over the given connection."""
    try:
        res = sess.compound([op.putfh(fh),
                             op.write(stateid, offset, FILE_SYNC4, data)],
                            pipe=pipe)
        check(res, msg="WRITE at %i" % offset)
        res = sess.compound([op.putfh(fh),
                             op.read(stateid, offset, len(data))], pipe=pipe)
        check(res, msg="READ at %i" % offset)
        results[index] = res.resarray[-1].switch.switch.data
    except Exception as e:
        results[index] = e


def testTwoConnectionsOneSession(t, env):
    """A second connection bound to a session carries its calls together
    with the first one, and the session goes on when the first one is lost

    FLAGS: rdmasession all
    CODE: RDMASESS4
    VERS: 1-
    """
    c = _own_transport(env)
    first = c.c1
    pipes = [first]
    try:
        client = c.new_client(env.testname(t))
        sess = _session(client, 256 * KiB)
        res = create_file(sess, env.testname(t))
        check(res)
        fh = res.resarray[-1].object
        stateid = res.resarray[-2].stateid

        second = c.connect(c.server_address)
        pipes.append(second)
        _bind(t, c, sess, second, CDFC4_FORE, "the second connection")

        # WRITE and READ back, on both connections at once: big pieces, so
        # that the data goes in chunks, and small ones that go inline
        size = min(200000, sess.fore_channel.maxrequestsize - OVERHEAD,
                   sess.fore_channel.maxresponsesize - OVERHEAD)
        sizes = [size, 1000, size - 1, 3001]
        workers = min(len(sizes) * 2, len(sess.fore_channel.slots))
        pieces = []
        offset = 0
        for i in range(workers):
            n = sizes[i % len(sizes)]
            pieces.append((offset, _pattern(n, 40 + i),
                           first if i % 2 == 0 else second))
            offset += n
        results = [None] * len(pieces)
        threads = [threading.Thread(target=_io_on,
                                    args=(sess, pipe, fh, stateid, off, data,
                                          results, i))
                   for i, (off, data, pipe) in enumerate(pieces)]
        for th in threads:
            th.start()
        for th in threads:
            th.join(120)
            if th.is_alive():
                t.fail("A WRITE or READ on one of the two connections did "
                       "not finish")
        for (off, data, pipe), got in zip(pieces, results):
            which = "first" if pipe is first else "second"
            if isinstance(got, Exception):
                t.fail("On the %s connection, at offset %i: %s" %
                       (which, off, got))
            if got != data:
                t.fail("On the %s connection, READ of %i bytes at offset %i "
                       "returned other data (first difference at %i)" %
                       (which, len(data), off, _first_difference(got, data)))

        # Lose the first connection: the session goes on over the second
        _drop(first)
        c.c1 = second
        res = sess.compound([op.putfh(fh), op.read(stateid, 0, size)],
                            pipe=second)
        check(res, msg="READ on the second connection after the first one "
              "was lost")
        if res.resarray[-1].switch.switch.data != pieces[0][1]:
            t.fail("After the first connection was lost, READ on the second "
                   "one returned other data")
        check(close_file(sess, fh, stateid), msg="CLOSE")
    finally:
        _close_transport(c, pipes)
