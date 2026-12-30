"""Callbacks over the RPC-over-RDMA backchannel.

With CREATE_SESSION4_FLAG_CONN_BACK_CHAN the server calls the client back on
the connection of the session.  Over RDMA (RFC 8167) the calls arrive as
inline RDMA_MSG, the client answers with an inline RDMA_MSG, and the receive
buffers kept for those calls are what the client grants the server as
backward credits.  The tests here get delegations and have another client
open the files, so that the server recalls them: CB_SEQUENCE and CB_RECALL,
for one delegation and for six together (in flight at once only if the
server uses more than one slot of the back channel).

They are plain NFSv4.1 and also pass over TCP; over --rdma they also check
that the callbacks came on the RDMA connection of the session.
"""
import threading
import time
from xdrdef.nfs4_const import *
from xdrdef.nfs4_type import open_owner4, openflag4
from .environment import check, fail, create_file, close_file
from .st_open import open_claim4
from .st_rdma_io import _require
import nfs_ops
op = nfs_ops.NFS4ops()

# How long to wait for the server to recall a delegation
RECALL_WAIT = 10


def _deleg_file(sess, name):
    """Create a file and get a read delegation on it.
    Returns the file handle, the open stateid and the delegation stateid."""
    access = OPEN4_SHARE_ACCESS_READ | OPEN4_SHARE_ACCESS_WANT_READ_DELEG
    res = create_file(sess, name, access=access)
    check(res, msg="Creating %s" % name)
    deleg = res.resarray[-2].delegation
    if deleg.delegation_type != OPEN_DELEGATE_READ:
        return res.resarray[-1].object, res.resarray[-2].stateid, None
    return (res.resarray[-1].object, res.resarray[-2].stateid,
            deleg.read.stateid)


def _conflicting_open(env, name, owner):
    """An OPEN for write of name, and GETFH: the results end with the open
    stateid and the file handle, as for close_file()"""
    claim = open_claim4(CLAIM_NULL, name)
    return env.home + [op.open(0, OPEN4_SHARE_ACCESS_WRITE,
                               OPEN4_SHARE_DENY_NONE,
                               open_owner4(0, owner),
                               openflag4(OPEN4_NOCREATE), claim),
                       op.getfh()]


class _Callbacks(object):
    """Records the CB_SEQUENCEs and CB_RECALLs of a client"""

    def __init__(self, client, expected):
        self.lock = threading.Lock()
        self.sequences = []     # (sessionid, slotid, sequenceid, connection)
        self.recalls = []       # (stateid, fh, connection)
        self.expected = expected
        self.all_in = threading.Event()
        client.cb_post_hook(OP_CB_SEQUENCE, self._sequence)
        client.cb_pre_hook(OP_CB_RECALL, self._recall)

    def _sequence(self, arg, env, res):
        with self.lock:
            self.sequences.append((arg.csa_sessionid, arg.csa_slotid,
                                   arg.csa_sequenceid,
                                   getattr(env.cred, "connection", None)))
        return res

    def _recall(self, arg, env):
        with self.lock:
            self.recalls.append((arg.stateid, arg.fh,
                                 getattr(env.cred, "connection", None)))
            if len(self.recalls) >= self.expected:
                # called once the reply is on its way
                env.notify = self.all_in.set


def _same_stateid(a, b):
    return a.other == b.other


def _check_connections(t, env, cbs):
    """Over --rdma, the callbacks came on the RDMA connection of the session
    (the client's first connection, the one its sessions use)"""
    if not getattr(env.opts, "rdma", False):
        return
    pipe = env.c1.c1
    for what, conn in ([("CB_SEQUENCE", s[3]) for s in cbs.sequences] +
                       [("CB_RECALL", r[2]) for r in cbs.recalls]):
        if conn is None:
            t.fail("%s: cannot tell which connection it came on" % what)
        if type(conn).__name__ != "RdmaPipe":
            t.fail("%s came on a %s, not over RDMA" %
                   (what, type(conn).__name__))
        if conn is not pipe:
            t.fail("%s came on another connection than the one of the "
                   "session" % what)


def _check_sequences(t, sess, cbs):
    """Every CB_SEQUENCE is for this session, on a slot of its back channel,
    and the sequence ids of each slot go up by one"""
    slots = {}
    for sessionid, slotid, seqid, _ in cbs.sequences:
        if sessionid != sess.sessionid:
            t.fail("CB_SEQUENCE for another session")
        if slotid >= len(sess.back_channel.slots):
            t.fail("CB_SEQUENCE on slot %i, the back channel has %i" %
                   (slotid, len(sess.back_channel.slots)))
        if slotid in slots and seqid != (slots[slotid] + 1) & 0xffffffff:
            t.fail("CB_SEQUENCE on slot %i with sequence id %i after %i" %
                   (slotid, seqid, slots[slotid]))
        slots[slotid] = seqid


def _finish_open(sess2, slot, ops):
    """The reply to a conflicting OPEN sent with compound_async, once the
    delegation is returned; retried while the server says NFS4ERR_DELAY"""
    res = sess2.listen(slot)
    check(res, [NFS4_OK, NFS4ERR_DELAY], msg="Conflicting OPEN")
    tries = 0
    while res.status == NFS4ERR_DELAY and tries < 20:
        time.sleep(0.5)
        res = sess2.compound(ops)
        tries += 1
    check(res, msg="Conflicting OPEN after the delegation was returned")
    return res


def testRecallOverRdma(t, env):
    """A delegation recalled through the backchannel: CB_SEQUENCE and
       CB_RECALL come on the connection of the session (over --rdma, as
       RDMA_MSG on the RDMA connection) and the replies get back

    FLAGS: rdmacb all
    CODE: RDMACB1
    VERS: 1-
    """
    name = env.testname(t)
    sess1 = env.c1.new_client_session(b"%s_1" % name)
    cbs = _Callbacks(sess1.client, 1)
    fh, openid, delegid = _deleg_file(sess1, name)
    if delegid is None:
        t.fail_support("The server gave no read delegation")
    sess2 = env.c1.new_client_session(b"%s_2" % name)
    ops = _conflicting_open(env, name, b"owner_%s_2" % name)
    slot = sess2.compound_async(ops)
    got = cbs.all_in.wait(RECALL_WAIT)
    # the CB_RECALL reply is queued: give it a moment to be sent
    env.sleep(.1)
    if got:
        check(sess1.compound([op.putfh(fh), op.delegreturn(delegid)]),
              msg="DELEGRETURN after CB_RECALL")
    res = _finish_open(sess2, slot, ops)
    if not got:
        t.fail("No CB_RECALL in %i seconds" % RECALL_WAIT)
    if not cbs.sequences:
        t.fail("CB_RECALL without CB_SEQUENCE")
    stateid, rfh, _ = cbs.recalls[0]
    if not _same_stateid(stateid, delegid):
        t.fail("CB_RECALL for another stateid than the delegation")
    _check_sequences(t, sess1, cbs)
    _check_connections(t, env, cbs)
    check(close_file(sess1, fh, openid))
    check(close_file(sess2, res.resarray[-1].object,
                     res.resarray[-2].stateid))
    if rfh != fh:
        t.pass_warn("CB_RECALL has another file handle than the OPEN gave")


def testSeveralRecallsOverRdma(t, env):
    """Six delegations recalled together: six callbacks on the connection
       of the session, each answered on its own.  Only a server that uses
       more than one slot of the back channel has several in flight at
       once, which over --rdma takes more than one backward credit (RFC
       8167); one that uses a single slot (Linux nfsd before multiple
       callback slots) sends them one after another, and the test passes
       with a warning that says so.

    FLAGS: rdmacb all
    CODE: RDMACB2
    VERS: 1-
    """
    count = 6
    name = env.testname(t)
    sess1 = env.c1.new_client_session(b"%s_1" % name)
    cbs = _Callbacks(sess1.client, count)
    # before any delegation is held: the OPENs are all outstanding at once
    sess2 = env.c1.new_client_session(b"%s_2" % name)
    _require(t, sess2, slots=count)
    files = []
    for i in range(count):
        fname = b"%s_%i" % (name, i)
        fh, openid, delegid = _deleg_file(sess1, fname)
        if delegid is None:
            t.fail_support("The server gave no read delegation")
        files.append((fname, fh, openid, delegid))
    pending = []
    for fname, _, _, _ in files:
        ops = _conflicting_open(env, fname, b"owner_%s_2" % fname)
        pending.append((sess2.compound_async(ops), ops))
    got = cbs.all_in.wait(RECALL_WAIT)
    env.sleep(.1)
    # return what was recalled, and the rest too, so that the OPENs finish
    for fname, fh, openid, delegid in files:
        sess1.compound([op.putfh(fh), op.delegreturn(delegid)])
    opened = [_finish_open(sess2, slot, ops) for slot, ops in pending]
    if not got:
        t.fail("%i of %i CB_RECALLs in %i seconds" %
               (len(cbs.recalls), count, RECALL_WAIT))
    other_fh = []
    for fname, fh, _, delegid in files:
        recalls = [r for r in cbs.recalls if _same_stateid(r[0], delegid)]
        if not recalls:
            t.fail("No CB_RECALL for %s" % fname)
        if fh not in [r[1] for r in recalls]:
            other_fh.append(fname)
    if len(cbs.sequences) < count:
        t.fail("%i CB_SEQUENCEs for %i CB_RECALLs" %
               (len(cbs.sequences), count))
    _check_sequences(t, sess1, cbs)
    _check_connections(t, env, cbs)
    for fname, fh, openid, _ in files:
        check(close_file(sess1, fh, openid))
    for res in opened:
        check(close_file(sess2, res.resarray[-1].object,
                         res.resarray[-2].stateid))
    if other_fh:
        t.pass_warn("CB_RECALL has another file handle than the OPEN gave, "
                    "for %i of the files" % len(other_fh))
    slots = set(s[1] for s in cbs.sequences)
    if len(slots) == 1:
        t.pass_warn("All %i callbacks came on slot %i of the back channel, "
                    "one at a time: none were in flight together" %
                    (len(cbs.sequences), slots.pop()))
