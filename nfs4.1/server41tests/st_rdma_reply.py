"""Replies too big to send inline over RPC-over-RDMA.

A reply that does not fit the negotiated inline size (RFC 8166) has to come
back through the Reply chunk the client provided with its call.  The READ
tests in st_rdma_io.py cover the Write chunk used for READ data; the tests
here make the server use the Reply chunk, for replies that are not a plain
READ: READDIR with many entries, and GETATTR results that add up.

They are plain NFSv4.1 and also pass over TCP.
"""
from .st_rdma_io import _big_session, _pattern, _require, KiB, OVERHEAD
from xdrdef.nfs4_const import *
from xdrdef.nfs4_type import createtype4
from .environment import check, fail, create_file, close_file
import nfs4lib
from nfs4lib import use_obj
import nfs_ops
op = nfs_ops.NFS4ops()

# The inline size is at most 4096 (RFC 8166 default 1024, Linux 4096)
INLINE_MAX = 4096

NAME_LEN = 120
NUM_ENTRIES = 100

DIR_ATTRS = ["type", "change", "size", "fileid", "mode", "numlinks", "owner",
             "owner_group", "time_modify", "space_used"]

GETATTR_ATTRS = ["supported_attrs", "type", "fh_expire_type", "change",
                 "size", "link_support", "symlink_support", "named_attr",
                 "fsid", "unique_handles", "lease_time", "rdattr_error",
                 "filehandle", "fileid", "mode", "numlinks", "owner",
                 "owner_group", "time_modify", "space_used", "maxname",
                 "maxread", "maxwrite"]


def _bitmap(names):
    return nfs4lib.list2bitmap([nfs4lib.attr2bitnum[n] for n in names
                                if n in nfs4lib.attr2bitnum])


def _entry_name(i):
    return (b"%03d_" % i).ljust(NAME_LEN, b"x")


def _make_dir(env, t, sess, count):
    """A directory under the home directory with count subdirectories with
    long names.  Returns its file handle and the names."""
    _require(t, sess, request=4 * KiB)     # up to 20 long names a COMPOUND
    name = env.testname(t)
    res = sess.compound(use_obj(sess.c.homedir) +
                        [op.create(createtype4(NF4DIR), name,
                                   {FATTR4_MODE: 0o755}),
                         op.getfh()])
    check(res, msg="Creating directory %s" % name)
    fh = res.resarray[-1].object
    names = [_entry_name(i) for i in range(count)]
    # SEQUENCE, then PUTFH and CREATE for each entry
    maxops = sess.fore_channel.maxoperations
    batch = max(1, min(20, (maxops - 1) // 2))
    for start in range(0, count, batch):
        ops = []
        for n in names[start:start + batch]:
            ops += [op.putfh(fh),
                    op.create(createtype4(NF4DIR), n, {FATTR4_MODE: 0o755})]
        check(sess.compound(ops), msg="Creating entries from %i" % start)
    return fh, name, names


def _remove_dir(sess, fh, name, names):
    """Best effort, so as not to leave a directory of long names behind"""
    try:
        for n in names:
            sess.compound([op.putfh(fh), op.remove(n)])
        sess.compound(use_obj(sess.c.homedir) + [op.remove(name)])
    except Exception:
        pass


def _list_dir(sess, fh, dircount, maxcount, attrs):
    """READDIR the whole directory.  Returns the names, in order, and the
    largest number of bytes of names and attributes in one reply."""
    names = []
    biggest = 0
    cookie = 0
    verf = b''
    while True:
        res = sess.compound([op.putfh(fh),
                             op.readdir(cookie, verf, dircount, maxcount,
                                        attrs)])
        check(res, msg="READDIR with cookie=%i, maxcount=%i" %
              (cookie, maxcount))
        reply = res.resarray[-1].reply
        if not reply.entries and not reply.eof:
            fail("READDIR returned no entries and not eof")
        size = 0
        for e in reply.entries:
            size += len(e.name) + 24
            if attrs and e.attrs:
                # a rough size, e.attrs is a dict of decoded values
                size += 16 * len(e.attrs)
                # these are directories
                if e.attrs.get(FATTR4_TYPE, NF4DIR) != NF4DIR:
                    fail("Entry %r is not a directory" % e.name)
            names.append(e.name)
        biggest = max(biggest, size)
        if reply.eof:
            break
        cookie = reply.entries[-1].cookie
        verf = res.resarray[-1].cookieverf
    return names, biggest


def _check_listing(t, got, expected, what):
    if sorted(got) != sorted(expected):
        missing = set(expected) - set(got)
        extra = set(got) - set(expected)
        t.fail("%s: %i entries, expected %i (%i missing, %i unexpected)" %
               (what, len(got), len(expected), len(missing), len(extra)))
    if len(set(got)) != len(got):
        t.fail("%s: an entry was returned twice" % what)


def testReaddirLarge(t, env):
    """READDIR of a directory of long names with a large maxcount, so that
       the reply cannot go inline

    FLAGS: rdmareply all
    CODE: RDMAREP1
    VERS: 1-
    """
    env.testname_for_session = env.testname(t)
    sess = _big_session(env, 128 * KiB)
    fh, name, expected = _make_dir(env, t, sess, NUM_ENTRIES)
    maxcount = min(64 * KiB, sess.fore_channel.maxresponsesize - OVERHEAD)
    names, biggest = _list_dir(sess, fh, maxcount, maxcount, 0)
    _check_listing(t, names, expected, "READDIR")
    _remove_dir(sess, fh, name, expected)
    if biggest <= INLINE_MAX:
        t.pass_warn("The largest READDIR reply was about %i bytes, so it "
                    "may not have used a Reply chunk" % biggest)


def testReaddirAttrs(t, env):
    """READDIR with many attributes per entry and a large maxcount

    FLAGS: rdmareply all
    CODE: RDMAREP2
    VERS: 1-
    """
    env.testname_for_session = env.testname(t)
    sess = _big_session(env, 128 * KiB)
    fh, name, expected = _make_dir(env, t, sess, NUM_ENTRIES)
    maxcount = min(64 * KiB, sess.fore_channel.maxresponsesize - OVERHEAD)
    names, biggest = _list_dir(sess, fh, maxcount, maxcount,
                               _bitmap(DIR_ATTRS))
    _check_listing(t, names, expected, "READDIR with attributes")
    _remove_dir(sess, fh, name, expected)
    if biggest <= INLINE_MAX:
        t.pass_warn("The largest READDIR reply was about %i bytes, so it "
                    "may not have used a Reply chunk" % biggest)


def testReaddirMaxcountSweep(t, env):
    """READDIR with maxcount on both sides of the inline sizes, so that a page
       goes inline or through the Reply chunk, and the listing is complete
       either way

    FLAGS: rdmareply all
    CODE: RDMAREP3
    VERS: 1-
    """
    env.testname_for_session = env.testname(t)
    sess = _big_session(env, 64 * KiB)
    fh, name, expected = _make_dir(env, t, sess, 40)
    limit = sess.fore_channel.maxresponsesize - OVERHEAD
    for maxcount in [1500, 2000, 3000, 4000, 4096, 4200, 6000, 8192, 20000]:
        if maxcount > limit:
            break
        names, _ = _list_dir(sess, fh, maxcount, maxcount,
                             _bitmap(DIR_ATTRS))
        _check_listing(t, names, expected, "READDIR maxcount=%i" % maxcount)
    _remove_dir(sess, fh, name, expected)


def _test_file(env, t, sess):
    res = create_file(sess, env.testname(t))
    check(res)
    return res.resarray[-1].object, res.resarray[-2].stateid


def _attrs_of(res, count):
    """The attribute results (dicts) of the last count GETATTRs of a COMPOUND"""
    # by repr: decoded values like fsid4 and nfstime4 have no __eq__
    return [{k: repr(v) for k, v in r.obj_attributes.items()}
            for r in res.resarray[-count:]]


def _diff(a, b):
    """Which attributes differ between two GETATTR results, for a message"""
    keys = sorted(set(a) | set(b))
    return ", ".join("%s: %r vs %r" % (nfs4lib.bitnum2attr.get(k, k)
                                       if hasattr(nfs4lib, "bitnum2attr")
                                       else k, a.get(k), b.get(k))
                     for k in keys if a.get(k) != b.get(k))


def testGetattrManyOps(t, env):
    """A COMPOUND of many GETATTRs, whose replies add up to more than the
       inline size

    FLAGS: rdmareply all
    CODE: RDMAREP4
    VERS: 1-
    """
    env.testname_for_session = env.testname(t)
    sess = _big_session(env, 64 * KiB)
    _require(t, sess, response=32 * KiB)
    fh, stateid = _test_file(env, t, sess)
    maxops = getattr(sess.fore_channel, "maxoperations", 128)
    count = max(1, min(60, maxops - 4))
    bits = _bitmap(GETATTR_ATTRS)
    res = sess.compound([op.putfh(fh)] + [op.getattr(bits)] * count)
    check(res)
    got = _attrs_of(res, count)
    for i, g in enumerate(got):
        if g != got[0]:
            t.fail("GETATTR result %i of one COMPOUND differs from the "
                   "first: %s" % (i, _diff(got[0], g)))
    rough = 16 * len(got[0]) * count
    if rough <= INLINE_MAX:
        t.pass_warn("The reply was about %i bytes, so it may not have used "
                    "a Reply chunk" % rough)
    check(close_file(sess, fh, stateid))


def testGetattrGrowingReply(t, env):
    """COMPOUNDs with more and more GETATTRs, so that the reply grows across
       each inline size

    FLAGS: rdmareply all
    CODE: RDMAREP5
    VERS: 1-
    """
    env.testname_for_session = env.testname(t)
    sess = _big_session(env, 64 * KiB)
    _require(t, sess, response=32 * KiB)
    fh, stateid = _test_file(env, t, sess)
    maxops = getattr(sess.fore_channel, "maxoperations", 128)
    bits = _bitmap(GETATTR_ATTRS)
    first = None
    for count in [1, 2, 3, 4, 5, 6, 7, 8, 10, 12, 16, 20, 24, 32, 48, 64]:
        if count + 3 > maxops:
            break
        res = sess.compound([op.putfh(fh)] + [op.getattr(bits)] * count)
        check(res, msg="COMPOUND with %i GETATTRs" % count)
        for g in _attrs_of(res, count):
            if first is None:
                first = g
            elif g != first:
                t.fail("A GETATTR result differs in a COMPOUND of %i: %s" %
                       (count, _diff(first, g)))
    check(close_file(sess, fh, stateid))
