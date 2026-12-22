#!/usr/bin/env python3
"""
Minimal example: read a file from an NFSv4.1 export using the pynfs library.

Usage (from the nfs4.1 directory, after `python3 setup.py build`):
    ./sample_code/read_file_client.py [--rdma] <server> <path-inside-export> [port]
    ./sample_code/read_file_client.py 127.0.0.1 /hello.txt
    ./sample_code/read_file_client.py --rdma 10.9.9.1 /srv/nfs/share/tree/file   # port 20049

--rdma uses RPC-over-RDMA (needs librdmacm and libibverbs from rdma-core).

<path-inside-export> is relative to the server's pseudo-fs root, i.e. the
same path you would see after mounting the server's root with NFSv4.
"""
import sys
import os

# Make the generated xdr/rpc packages importable when run from the source tree
here = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(here, ".."))
sys.path.insert(0, os.path.join(here, "..", ".."))

import nfs4client
import nfs_ops
from nfs4lib import check
from xdrdef.nfs4_const import *
from xdrdef.nfs4_type import *
from rpc.security import AuthSys

op = nfs_ops.NFS4ops()


def main():
    args = sys.argv[1:]
    RDMA = "--rdma" in args
    args = [a for a in args if a != "--rdma"]
    server = args[0].encode()
    path = [c.encode() for c in args[1].split("/") if c]
    port = int(args[2]) if len(args) > 2 else (20049 if RDMA else 2049)

    # 1. Connect and set credentials (AUTH_SYS as the current user)
    client = nfs4client.NFS4Client(server, port, minorversion=1, rdma=RDMA)
    client.set_cred(AuthSys().init_cred(uid=os.getuid(), gid=os.getgid(),
                                        name=b"pynfs-example"))

    # 2. EXCHANGE_ID + CREATE_SESSION + RECLAIM_COMPLETE
    sess = client.new_client_session(b"read_file_client")

    # A READ reply (data plus the PUTFH and READ headers) must fit in the
    # session's maximum response size, or the server says NFS4ERR_REP_TOO_BIG
    chunk = min(32768, sess.fore_channel.maxresponsesize - 512)

    # 3. PUTROOTFH, LOOKUP dir..., OPEN(file, read), GETFH
    dirpath, name = path[:-1], path[-1]
    ops = [op.putrootfh()] + [op.lookup(d) for d in dirpath]
    ops += [op.open(0, OPEN4_SHARE_ACCESS_READ | OPEN4_SHARE_ACCESS_WANT_NO_DELEG,
                    OPEN4_SHARE_DENY_NONE,
                    open_owner4(0, b"read_file_client_owner"),
                    openflag4(OPEN4_NOCREATE),
                    open_claim4(CLAIM_NULL, name)),
            op.getfh()]
    res = sess.compound(ops)
    check(res, msg="open %s" % args[1])
    stateid = res.resarray[-2].stateid
    fh = res.resarray[-1].object

    # 4. READ until EOF
    data, offset = b"", 0
    while True:
        res = sess.compound([op.putfh(fh), op.read(stateid, offset, chunk)])
        check(res, msg="read")
        r = res.resarray[-1].switch.switch
        data += r.data
        offset += len(r.data)
        if r.eof:
            break

    # 5. CLOSE
    check(sess.compound([op.putfh(fh), op.close(0, stateid)]), msg="close")

    sys.stdout.buffer.write(data)


if __name__ == "__main__":
    if len([a for a in sys.argv[1:] if a != "--rdma"]) < 2:
        sys.exit(__doc__)
    main()
