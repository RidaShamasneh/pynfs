"""READs of every length and position over RPC-over-RDMA.

A READ of more than a couple of KiB gets a Write chunk (RFC 8166 and RFC
8267): the server writes the data straight into memory of the client, and the
reply says how much it wrote.  st_rdma_io.py reads back whole files.  The tests
here read where the data is short of what was asked for, at and past the end
of the file, with lengths that are not multiples of four (XDR padding), two
READs in one COMPOUND, a READ with other operations after it, READDIR and
READ in one COMPOUND, and READ_PLUS.

They are plain NFSv4.1 and also pass over TCP.
"""
from .st_rdma_io import _big_session, _pattern, _write_all, KiB, MiB, OVERHEAD
from xdrdef.nfs4_const import *
from xdrdef.nfs4_type import createtype4
from .environment import check, fail, create_file, close_file
import nfs4lib
from nfs4lib import use_obj
import nfs_ops
op = nfs_ops.NFS4ops()


def _make_file(env, t, size, seed, session_size=64 * KiB):
    """A session, and a file of size bytes of known data, open for reading"""
    env.testname_for_session = env.testname(t)
    sess = _big_session(env, session_size)
    res = create_file(sess, env.testname(t))
    check(res)
    fh = res.resarray[-1].object
    stateid = res.resarray[-2].stateid
    data = _pattern(size, seed)
    _write_all(sess, fh, stateid, data)
    return sess, fh, stateid, data


def _read_range(sess, fh, stateid, offset, count):
    """READ count bytes from offset, in as many READs as the server needs.
    Returns the data, and whether the last READ said eof."""
    limit = max(1, sess.fore_channel.maxresponsesize - OVERHEAD)
    got = []
    eof = False
    left = count
    while left > 0:
        res = sess.compound([op.putfh(fh),
                             op.read(stateid, offset, min(left, limit))])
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


def testReadShortAtEof(t, env):
    """READ more than the file has left, so that the Write chunk is bigger
       than the data and the server fills only some of it

    FLAGS: rdmaread all
    CODE: RDMAREAD1
    VERS: 1-
    """
    size = 10000
    sess, fh, stateid, data = _make_file(env, t, size, 700, 1 * MiB + KiB)
    limit = sess.fore_channel.maxresponsesize - OVERHEAD
    for off, count in [(6000, 20000), (9999, 8192), (0, size + 1),
                       (0, 65536), (5000, 1 * MiB), (1, 4096 * 4)]:
        count = min(count, limit)
        want = data[off:off + count]
        back, eof = _read_range(sess, fh, stateid, off, count)
        if back != want:
            t.fail("READ of %i bytes at %i of a file of %i: got %i bytes "
                   "and wanted %i, %s" % (count, off, size, len(back),
                                          len(want),
                                          "differing" if len(back) == len(want)
                                          else "not the same"))
        if off + count >= size and not eof:
            t.fail("READ of %i bytes at %i reached the end of the file "
                   "without eof" % (count, off))
    check(close_file(sess, fh, stateid))


def testReadAtAndPastEof(t, env):
    """READ at the end of the file and beyond it: no data, eof

    FLAGS: rdmaread all
    CODE: RDMAREAD2
    VERS: 1-
    """
    size = 5000
    sess, fh, stateid, data = _make_file(env, t, size, 701)
    for off in [size, size + 1, size + 4096, size + 100000]:
        res = sess.compound([op.putfh(fh), op.read(stateid, off, 8192)])
        check(res, msg="READ of 8192 bytes at %i of a file of %i" %
              (off, size))
        r = res.resarray[-1].switch.switch
        if len(r.data) != 0:
            t.fail("READ at %i of a file of %i returned %i bytes" %
                   (off, size, len(r.data)))
        if not r.eof:
            t.fail("READ at %i of a file of %i did not say eof" % (off, size))
    check(close_file(sess, fh, stateid))


def testReadZeroCount(t, env):
    """READ of zero bytes: success, no data

    FLAGS: rdmaread all
    CODE: RDMAREAD3
    VERS: 1-
    """
    sess, fh, stateid, data = _make_file(env, t, 4096, 702)
    for off in [0, 100, 4096, 10000]:
        res = sess.compound([op.putfh(fh), op.read(stateid, off, 0)])
        check(res, msg="READ of 0 bytes at %i" % off)
        if len(res.resarray[-1].switch.switch.data) != 0:
            t.fail("READ of 0 bytes at %i returned data" % off)
    check(close_file(sess, fh, stateid))


def testReadUnalignedLengths(t, env):
    """READ lengths around the size where a Write chunk starts to be used and
       not a multiple of four, at odd offsets

    FLAGS: rdmaread all
    CODE: RDMAREAD4
    VERS: 1-
    """
    size = 9000
    sess, fh, stateid, data = _make_file(env, t, size, 703)
    counts = [1, 2, 3, 4, 5, 2047, 2048, 2049, 2050, 2051, 4093, 4094, 4095,
              4096, 4097, 4099, 5001]
    for off in [0, 1, 3, 4095]:
        for count in counts:
            back, _ = _read_range(sess, fh, stateid, off, count)
            if back != data[off:off + count]:
                t.fail("READ of %i bytes at %i returned the wrong data "
                       "(%i bytes)" % (count, off, len(back)))
    check(close_file(sess, fh, stateid))


def testReadTwoInCompound(t, env):
    """Two READs in one COMPOUND, so that each result has to be told apart

    FLAGS: rdmaread all
    CODE: RDMAREAD5
    VERS: 1-
    """
    size = 70000
    sess, fh, stateid, data = _make_file(env, t, size, 704, 128 * KiB)
    for a, b in [(100, 100), (3000, 3000), (8000, 6000), (30000, 30000)]:
        res = sess.compound([op.putfh(fh),
                             op.read(stateid, 0, a),
                             op.read(stateid, a, b)])
        check(res, msg="Two READs of %i and %i bytes" % (a, b))
        first = res.resarray[-2].switch.switch.data
        second = res.resarray[-1].switch.switch.data
        if first != data[:len(first)] or len(first) == 0:
            t.fail("The first of two READs of %i and %i bytes is wrong" %
                   (a, b))
        if len(first) == a and (second != data[a:a + len(second)] or
                                len(second) == 0):
            t.fail("The second of two READs of %i and %i bytes is wrong" %
                   (a, b))
    check(close_file(sess, fh, stateid))


def _check_read(t, res, index, data, offset, count, what):
    """The READ result at index has the count bytes of data at offset"""
    r = res.resarray[index].switch.switch
    want = data[offset:offset + count]
    if r.data != want:
        t.fail("%s: READ of %i bytes at %i returned %i bytes, %s" %
               (what, count, offset, len(r.data),
                "differing" if len(r.data) == len(want) else
                "wanted %i" % len(want)))


def testReadThenOtherOps(t, env):
    """A READ with other operations after it, so that the reply goes on
       after the READ data.  Over RDMA, the whole reply goes in a Reply
       chunk, or, when the rest fits the inline size (4096 with Linux
       nfsd, not the default 1024), the data goes in a Write chunk and the
       rest inline.  Lengths that are not multiples of four put an XDR pad
       between the data and what follows.

    FLAGS: rdmaread all
    CODE: RDMAREAD8
    VERS: 1-
    """
    size = 40000
    sess, fh, stateid, data = _make_file(env, t, size, 705)
    attrs = nfs4lib.list2bitmap([FATTR4_TYPE, FATTR4_SIZE])
    for count in [100, 1001, 3000, 4093, 8000, 30001]:
        offset = 7
        shapes = [
            ("READ, GETFH",
             [op.putfh(fh), op.read(stateid, offset, count), op.getfh()],
             -2),
            ("READ, GETATTR",
             [op.putfh(fh), op.read(stateid, offset, count),
              op.getattr(attrs)],
             -2),
            ("GETFH, READ, GETATTR, GETFH",
             [op.putfh(fh), op.getfh(), op.read(stateid, offset, count),
              op.getattr(attrs), op.getfh()],
             -3),
        ]
        for what, ops, index in shapes:
            res = sess.compound(ops)
            check(res, msg="%s with a READ of %i bytes" % (what, count))
            _check_read(t, res, index, data, offset, count, what)
            for r in res.resarray[index + 1:]:
                if r.resop == OP_GETFH and r.object != fh:
                    t.fail("%s with a READ of %i bytes: GETFH after the "
                           "READ returned the wrong file handle" %
                           (what, count))
                if r.resop == OP_GETATTR:
                    got = r.obj_attributes
                    if got.get(FATTR4_SIZE) != size or \
                            got.get(FATTR4_TYPE) != NF4REG:
                        t.fail("%s with a READ of %i bytes: GETATTR after "
                               "the READ returned %r" % (what, count, got))
    check(close_file(sess, fh, stateid))


def testReaddirAndReadInCompound(t, env):
    """READDIR and READ in one COMPOUND, in both orders, so that a server
       that puts the data of both where the transport can send it straight
       from has to keep the two apart

    FLAGS: rdmaread all
    CODE: RDMAREAD9
    VERS: 1-
    """
    size = 40000
    sess, fh, stateid, data = _make_file(env, t, size, 706)
    dirname = env.testname(t) + b"_dir"
    res = sess.compound(use_obj(sess.c.homedir) +
                        [op.create(createtype4(NF4DIR), dirname,
                                   {FATTR4_MODE: 0o755}),
                         op.getfh()])
    check(res, msg="Creating directory %s" % dirname)
    dirfh = res.resarray[-1].object
    names = [(b"%03d_" % i).ljust(100, b"e") for i in range(40)]
    for start in range(0, len(names), 20):
        ops = []
        for n in names[start:start + 20]:
            ops += [op.putfh(dirfh),
                    op.create(createtype4(NF4DIR), n, {FATTR4_MODE: 0o755})]
        check(sess.compound(ops), msg="Creating entries from %i" % start)
    attrs = nfs4lib.list2bitmap([FATTR4_TYPE, FATTR4_FILEID])
    readdir = op.readdir(0, b'', 16384, 16384, attrs)
    try:
        for count in [100, 3000, 4093, 8000, 30001]:
            offset = 3
            shapes = [
                ("READDIR, READ",
                 [op.putfh(dirfh), readdir,
                  op.putfh(fh), op.read(stateid, offset, count)],
                 -1, -3),
                ("READ, READDIR",
                 [op.putfh(fh), op.read(stateid, offset, count),
                  op.putfh(dirfh), readdir],
                 -3, -1),
            ]
            # read_at and readdir_at: where their results are
            for what, ops, read_at, readdir_at in shapes:
                res = sess.compound(ops)
                check(res, msg="%s with a READ of %i bytes" % (what, count))
                _check_read(t, res, read_at, data, offset, count, what)
                reply = res.resarray[readdir_at].reply
                got = [e.name for e in reply.entries]
                if not reply.eof or sorted(got) != sorted(names):
                    t.fail("%s with a READ of %i bytes: READDIR returned "
                           "%i of the %i entries%s" %
                           (what, count, len(set(got) & set(names)),
                            len(names), "" if reply.eof else ", no eof"))
    finally:
        # best effort, so as not to leave the directory behind
        try:
            for n in names:
                sess.compound([op.putfh(dirfh), op.remove(n)])
            sess.compound(use_obj(sess.c.homedir) + [op.remove(dirname)])
        except Exception:
            pass
    check(close_file(sess, fh, stateid))


def _read_plus(t, sess, fh, stateid, offset, count):
    """READ_PLUS, as the bytes of the range, holes as zeros, and eof"""
    res = sess.compound([op.putfh(fh), op.read_plus(stateid, offset, count)])
    if res.status in (NFS4ERR_NOTSUPP, NFS4ERR_OP_ILLEGAL):
        t.fail_support("READ_PLUS is not supported: %s" %
                       nfsstat4[res.status])
    check(res, msg="READ_PLUS of %i bytes at %i" % (count, offset))
    r = res.resarray[-1].switch.switch
    out = bytearray()
    pos = offset
    for c in r.rpr_contents:
        if c.rpc_content == NFS4_CONTENT_DATA:
            if c.rpc_data.d_offset != pos:
                t.fail("READ_PLUS data at %i, expected %i" %
                       (c.rpc_data.d_offset, pos))
            out += c.rpc_data.d_data
            pos += len(c.rpc_data.d_data)
        elif c.rpc_content == NFS4_CONTENT_HOLE:
            if c.rpc_hole.di_offset != pos:
                t.fail("READ_PLUS hole at %i, expected %i" %
                       (c.rpc_hole.di_offset, pos))
            out += bytes(c.rpc_hole.di_length)
            pos += c.rpc_hole.di_length
        else:
            t.fail("READ_PLUS content of type %r" % c.rpc_content)
    return bytes(out), r.rpr_eof


def testReadPlusData(t, env):
    """READ_PLUS of a file of data with no holes

    FLAGS: rdmaread all
    CODE: RDMAREAD6
    VERS: 2-
    """
    size = 20000
    sess, fh, stateid, data = _make_file(env, t, size, 705)
    for off, count in [(0, size), (0, 4096), (1, 10000), (5000, 40000)]:
        back, eof = _read_plus(t, sess, fh, stateid, off, count)
        want = data[off:off + count]
        if back[:len(want)] != want[:len(back)] or len(back) == 0:
            t.fail("READ_PLUS of %i bytes at %i returned the wrong data" %
                   (count, off))
        if len(back) == len(want) and off + count >= size and not eof:
            t.fail("READ_PLUS reached the end of the file without eof")
    check(close_file(sess, fh, stateid))


def testReadPlusSparse(t, env):
    """READ_PLUS of a file with a hole between two pieces of data

    FLAGS: rdmaread all
    CODE: RDMAREAD7
    VERS: 2-
    """
    sess, fh, stateid, _ = _make_file(env, t, 0, 706, 512 * KiB)
    first = _pattern(4096, 707)
    second = _pattern(4096, 708)
    gap = 200000
    for off, data in [(0, first), (gap, second)]:
        res = sess.compound([op.putfh(fh),
                             op.write(stateid, off, FILE_SYNC4, data)])
        check(res)
    size = gap + len(second)
    want = first + bytes(gap - len(first)) + second
    limit = sess.fore_channel.maxresponsesize - OVERHEAD
    count = min(size, limit)
    back, eof = _read_plus(t, sess, fh, stateid, 0, count)
    if back != want[:len(back)] or len(back) == 0:
        t.fail("READ_PLUS of a sparse file returned the wrong data "
               "(%i bytes)" % len(back))
    check(close_file(sess, fh, stateid))
