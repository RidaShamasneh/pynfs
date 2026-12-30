"""Calls too big to send inline over RPC-over-RDMA.

A call that does not fit the negotiated inline size (RFC 8166) is sent as a
"long call": the RPC call itself goes in a Read chunk the server fetches with
an RDMA Read (RDMA_NOMSG), or, for a WRITE, the data does and the rest is
sent inline.  st_rdma_io.py covers a single big WRITE; the tests here make the
server handle other calls that are too big, and WRITEs with other operations
before and after them.

They are plain NFSv4.1 and also pass over TCP.
"""
from .st_rdma_io import _big_session, _pattern, _write_all, _read_all, \
    _write_rest, _read_range, _require, KiB, OVERHEAD
from xdrdef.nfs4_const import *
from xdrdef.nfs4_type import createtype4, nfsace4
from .environment import check, fail, create_file, close_file
import nfs4lib
from nfs4lib import use_obj
import nfs_ops
op = nfs_ops.NFS4ops()

SIZE_BIT = nfs4lib.attr2bitnum["size"]


def _size_of(result):
    return result.obj_attributes[SIZE_BIT]


def _identity(result):
    """What tells one object from another, from a GETATTR"""
    attrs = result.obj_attributes
    fsid = attrs[FATTR4_FSID]
    # fileid is RECOMMENDED, so a server need not have it
    return fsid.major, fsid.minor, attrs.get(FATTR4_FILEID)


def _remove(sess, name):
    """Best effort cleanup"""
    try:
        sess.compound(use_obj(sess.c.homedir) + [op.remove(name)])
    except Exception:
        pass


def testLongCompoundLookups(t, env):
    """A COMPOUND of LOOKUPs of a 200 byte name, each followed by LOOKUPP,
       so that the call grows across each inline size

    FLAGS: rdmalong all
    CODE: RDMALONG1
    VERS: 1-
    """
    env.testname_for_session = env.testname(t)
    sess = _big_session(env, 16 * KiB)
    _require(t, sess, request=8 * KiB)
    home = sess.c.homedir
    long_name = (env.testname(t) + b"_").ljust(200, b"d")
    which = nfs4lib.list2bitmap([FATTR4_FSID, FATTR4_FILEID])
    res = sess.compound(use_obj(home) + [op.getattr(which)])
    check(res)
    home_id = _identity(res.resarray[-1])
    check(sess.compound(use_obj(home) +
                        [op.create(createtype4(NF4DIR), long_name,
                                   {FATTR4_MODE: 0o755})]),
          msg="Creating a directory with a 200 byte name")
    maxops = getattr(sess.fore_channel, "maxoperations", 128)
    for pairs in [1, 2, 3, 4, 5, 6, 8, 12, 16, 25]:
        # SEQUENCE, the way to the home directory, the pairs and a GETATTR
        if len(use_obj(home)) + 2 * pairs + 2 > maxops:
            break
        ops = use_obj(home) + [op.lookup(long_name), op.lookupp()] * pairs + \
            [op.getattr(which)]
        res = sess.compound(ops)
        check(res, msg="COMPOUND with %i LOOKUP and LOOKUPP pairs" % pairs)
        if _identity(res.resarray[-1]) != home_id:
            t.fail("Wrong directory after %i pairs" % pairs)
    _remove(sess, long_name)


def testLongSymlink(t, env):
    """CREATE a symlink with a target of sizes around the inline sizes, and
       READLINK it, so that the call and the reply are both big

    FLAGS: rdmalong all
    CODE: RDMALONG2
    VERS: 1-
    """
    env.testname_for_session = env.testname(t)
    sess = _big_session(env, 16 * KiB)
    # the server may count on the longest target for a READLINK reply
    _require(t, sess, request=8 * KiB, response=8 * KiB)
    home = sess.c.homedir
    for size in [200, 900, 1100, 2000, 3000, 4000]:
        name = b"%s.%i" % (env.testname(t), size)
        # a path of components of 100 bytes, that does not exist
        hexed = _pattern(size, size).hex().encode()
        target = (b"/nonexistent/" + b"/".join(
            hexed[i:i + 100] for i in range(0, len(hexed), 100)))[:size]
        res = sess.compound(use_obj(home) +
                            [op.create(createtype4(NF4LNK, linkdata=target),
                                       name, {FATTR4_MODE: 0o777}),
                             op.getfh()])
        check(res, msg="CREATE of a symlink with a target of %i bytes" % size)
        fh = res.resarray[-1].object
        res = sess.compound([op.putfh(fh), op.readlink()])
        check(res, msg="READLINK of a target of %i bytes" % size)
        back = res.resarray[-1].switch.switch.link
        if back != target:
            t.fail("Symlink target of %i bytes came back as %i bytes, %s" %
                   (size, len(back),
                    "differing" if len(back) == size else "not the same"))
        _remove(sess, name)


def testLongOpenOwner(t, env):
    """OPEN with an open owner up to the 1024 byte limit, so that the call
       crosses the smallest inline size

    FLAGS: rdmalong all
    CODE: RDMALONG3
    VERS: 1-
    """
    env.testname_for_session = env.testname(t)
    sess = _big_session(env, 8 * KiB)
    _require(t, sess, request=2 * KiB)
    home = sess.c.homedir
    for size in [100, 800, 900, 1000, 1024]:
        owner = _pattern(size, 300 + size).hex().encode()[:size]
        name = b"%s.%i" % (env.testname(t), size)
        res = create_file(sess, owner, path=home + [name])
        check(res, msg="OPEN with an owner of %i bytes" % size)
        fh = res.resarray[-1].object
        stateid = res.resarray[-2].stateid
        check(close_file(sess, fh, stateid))
        _remove(sess, name)


def testLongClientOwner(t, env):
    """EXCHANGE_ID with a client owner of about 1000 bytes

    FLAGS: rdmalong all
    CODE: RDMALONG4
    VERS: 1-
    """
    name = (env.testname(t) + b"-").ljust(1000, b"c")
    c = env.c1.new_client(name)
    sess = c.create_session()
    check(sess.compound([op.reclaim_complete(False)]))


def testWriteAmongOtherOps(t, env):
    """WRITE with operations before and after it in the COMPOUND, so that
       the data is in the middle of the call and the rest of the call follows
       it

    FLAGS: rdmalong all
    CODE: RDMALONG5
    VERS: 1-
    """
    env.testname_for_session = env.testname(t)
    sess = _big_session(env, 48 * KiB)
    home = sess.c.homedir
    size_bits = nfs4lib.list2bitmap([SIZE_BIT])
    limit = sess.fore_channel.maxrequestsize - OVERHEAD
    for n, size in enumerate([1500, 2100, 4096, 5000, 8000, 40000]):
        if size > limit:
            break
        name = b"%s.%i" % (env.testname(t), size)
        res = create_file(sess, name)
        check(res)
        fh = res.resarray[-1].object
        stateid = res.resarray[-2].stateid
        data = _pattern(size, 400 + n)
        res = sess.compound([op.putfh(fh), op.getfh(),
                             op.getattr(size_bits),
                             op.write(stateid, 0, FILE_SYNC4, data),
                             op.getattr(size_bits), op.getfh()])
        check(res, msg="WRITE of %i bytes among other operations" % size)
        w = res.resarray[-3].switch.switch
        # the size is that of what this WRITE took, which may not be all
        if _size_of(res.resarray[-2]) != w.count:
            t.fail("Size is %i after a WRITE of %i bytes" %
                   (_size_of(res.resarray[-2]), w.count))
        if res.resarray[-1].object != fh:
            t.fail("The file handle at the end of the COMPOUND is wrong")
        _write_rest(sess, fh, stateid, 0, data, w.count)
        back = _read_all(sess, fh, stateid, size)
        if back != data:
            t.fail("Data of %i bytes differs when read back" % size)
        check(close_file(sess, fh, stateid))


def testTwoWritesInCompound(t, env):
    """Two WRITEs in one COMPOUND, one after the other, so that the call has
       two pieces of data and perhaps two Read chunks

    FLAGS: rdmalong all
    CODE: RDMALONG6
    VERS: 1-
    """
    env.testname_for_session = env.testname(t)
    sess = _big_session(env, 64 * KiB)
    limit = sess.fore_channel.maxrequestsize - OVERHEAD
    for n, (a, b) in enumerate([(100, 100), (700, 700), (3000, 3000),
                                (6000, 5000), (20000, 20000)]):
        if a + b > limit:
            break
        name = b"%s.%i" % (env.testname(t), a)
        res = create_file(sess, name)
        check(res)
        fh = res.resarray[-1].object
        stateid = res.resarray[-2].stateid
        first = _pattern(a, 500 + n)
        second = _pattern(b, 600 + n)
        res = sess.compound([op.putfh(fh),
                             op.write(stateid, 0, FILE_SYNC4, first),
                             op.write(stateid, a, FILE_SYNC4, second)])
        check(res, msg="Two WRITEs of %i and %i bytes" % (a, b))
        counts = [r.switch.switch.count for r in res.resarray[-2:]]
        _write_rest(sess, fh, stateid, 0, first, counts[0])
        _write_rest(sess, fh, stateid, a, second, counts[1])
        back = _read_all(sess, fh, stateid, a + b)
        if back != first + second:
            want = first + second
            # again, in READs small enough to come inline: if these are right
            # the data was stored right and only the big READ was wrong
            small = b"".join(
                _read_range(sess, fh, stateid, o, 1000)[0]
                for o in range(0, a + b, 1000))
            tail = back[a:]
            what = ("zeros" if not any(tail) else
                    "the first piece" if tail == first[:len(tail)] else
                    "the second piece shifted" if second[1:] == tail[:-1] or
                    second[:-1] == tail[1:] else "something else")
            bad = [i for i in range(min(len(back), len(want)))
                   if back[i] != want[i]]
            t.fail("Data of two WRITEs of %i and %i bytes differs: read %i "
                   "bytes, %i differ, first at %i, last at %i; the first "
                   "piece is %s and the second %s, which looks like %s; "
                   "read in small READs the data is %s" %
                   (a, b, len(back), len(bad), bad[0] if bad else -1,
                    bad[-1] if bad else -1,
                    "right" if back[:a] == first else "wrong",
                    "right" if back[a:] == second else "wrong", what,
                    "right" if small == want else "wrong too"))
        check(close_file(sess, fh, stateid))


# How a server may turn down a big ACL: it does not support it (RFC 8881
# section 6.2.1.2), will not take so many entries, has no room for it, or gave
# the session too small a request size.  Any other error is a failure.
ACL_REFUSALS = [NFS4ERR_ATTRNOTSUPP, NFS4ERR_INVAL, NFS4ERR_FBIG,
                NFS4ERR_NOSPC, NFS4ERR_DQUOT, NFS4ERR_REQ_TOO_BIG]


def testLargeAcl(t, env):
    """SETATTR of an ACL of 300 entries, which is a call too big to go inline,
       and GETATTR of it.  The server may refuse an ACL like this or none at
       all (ACL_REFUSALS), which is not a failure; any other error, such as a
       call it cannot decode, is.

    FLAGS: rdmalong all
    CODE: RDMALONG7
    VERS: 1-
    """
    env.testname_for_session = env.testname(t)
    sess = _big_session(env, 16 * KiB)
    _require(t, sess, response=12 * KiB)       # for the GETATTR of the ACL
    res = create_file(sess, env.testname(t))
    check(res)
    fh = res.resarray[-1].object
    stateid = res.resarray[-2].stateid
    whos = [b"OWNER@", b"GROUP@", b"EVERYONE@"]
    acl = [nfsace4(ACE4_ACCESS_ALLOWED_ACE_TYPE, 0,
                   ACE4_READ_DATA | (ACE4_WRITE_DATA if i % 2 else 0),
                   whos[i % 3]) for i in range(300)]
    res = sess.compound([op.putfh(fh), op.setattr(stateid, {FATTR4_ACL: acl})])
    check(res, [NFS4_OK] + ACL_REFUSALS, msg="SETATTR of a large ACL")
    if res.status != NFS4_OK:
        t.fail_support("The server does not take this ACL: %s" %
                       nfsstat4[res.status])
    res = sess.compound([op.putfh(fh),
                         op.getattr(nfs4lib.list2bitmap([FATTR4_ACL]))])
    check(res)
    got = res.resarray[-1].obj_attributes
    if not got.get(FATTR4_ACL):
        t.fail("GETATTR returned no ACL after SETATTR of one")
    check(close_file(sess, fh, stateid))
