/* NFSv4.1 client for Windows
 * Copyright (C) 2012 The Regents of the University of Michigan
 * Copyright (C) 2023-2026 Roland Mainz <roland.mainz@nrubsig.org>
 *
 * Olga Kornievskaia <aglo@umich.edu>
 * Casey Bodley <cbodley@umich.edu>
 * Roland Mainz <roland.mainz@nrubsig.org>
 *
 * This library is free software; you can redistribute it and/or modify it
 * under the terms of the GNU Lesser General Public License as published by
 * the Free Software Foundation; either version 2.1 of the License, or (at
 * your option) any later version.
 *
 * This library is distributed in the hope that it will be useful, but
 * without any warranty; without even the implied warranty of merchantability
 * or fitness for a particular purpose.  See the GNU Lesser General Public
 * License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public License
 * along with this library; if not, write to the Free Software Foundation,
 * Inc., 51 Franklin Street, Fifth Floor, Boston, MA
 */

#include <Windows.h>
#include <stdio.h>
#include <time.h>

#include "nfs41_build_features.h"
#include "upcall.h"
#include "upcallutil.h"
#include "nfs41_driver.h" /* |NFS41_SYSOP_REPARSE_GET|+|NFS41_SYSOP_UNMOUNT| */
#include "daemon_debug.h"
#include "util.h"

extern const nfs41_upcall_op nfs41_op_mount;
extern const nfs41_upcall_op nfs41_op_unmount;
extern const nfs41_upcall_op nfs41_op_open;
extern const nfs41_upcall_op nfs41_op_close;
extern const nfs41_upcall_op nfs41_op_read;
extern const nfs41_upcall_op nfs41_op_write;
extern const nfs41_upcall_op nfs41_op_lock;
extern const nfs41_upcall_op nfs41_op_unlock;
extern const nfs41_upcall_op nfs41_op_readdir;
extern const nfs41_upcall_op nfs41_op_getattr;
extern const nfs41_upcall_op nfs41_op_setattr;
extern const nfs41_upcall_op nfs41_op_getexattr;
extern const nfs41_upcall_op nfs41_op_setexattr;
extern const nfs41_upcall_op nfs41_op_reparse_get;
extern const nfs41_upcall_op nfs41_op_reparse_set;
extern const nfs41_upcall_op nfs41_op_volume;
extern const nfs41_upcall_op nfs41_op_getacl;
extern const nfs41_upcall_op nfs41_op_setacl;
extern const nfs41_upcall_op nfs41_op_queryallocatedranges;
extern const nfs41_upcall_op nfs41_op_setzerodata;
extern const nfs41_upcall_op nfs41_op_duplicatedata;
extern const nfs41_upcall_op nfs41_op_offload_datacopy;
extern const nfs41_upcall_op nfs41_op_queryidmapinfo;
extern const nfs41_upcall_op nfs41_op_querydelegationinfo;
extern const nfs41_upcall_op nfs41_op_requestdelegation;
extern const nfs41_upcall_op nfs41_op_returndelegation;
extern const nfs41_upcall_op nfs41_op_setdaemondebuglevel;
extern const nfs41_upcall_op nfs41_op_collapse_open;
extern const nfs41_upcall_op nfs41_op_cleanup_fobx;

/* |_nfs41_opcodes| and |g_upcall_op_table| must be in sync! */
static const nfs41_upcall_op *g_upcall_op_table[] = {
    NULL,
    &nfs41_op_mount,
    &nfs41_op_unmount,
    &nfs41_op_open,
    &nfs41_op_collapse_open,
    &nfs41_op_cleanup_fobx,
    &nfs41_op_close,
    &nfs41_op_read,
    &nfs41_op_write,
    &nfs41_op_lock,
    &nfs41_op_unlock,
    &nfs41_op_readdir,
    &nfs41_op_getattr, /* NFS41_SYSOP_FILE_QUERY */
    &nfs41_op_setattr, /* NFS41_SYSOP_FILE_SET */
    &nfs41_op_setattr, /* NFS41_SYSOP_FILE_SET_AT_CLEANUP */
    &nfs41_op_getexattr,
    &nfs41_op_setexattr,
    &nfs41_op_reparse_get,
    &nfs41_op_reparse_set,
    &nfs41_op_volume,
    &nfs41_op_getacl,
    &nfs41_op_setacl,
    &nfs41_op_queryallocatedranges,
    &nfs41_op_setzerodata,
    &nfs41_op_duplicatedata,
    &nfs41_op_offload_datacopy,
    &nfs41_op_queryidmapinfo,
    &nfs41_op_querydelegationinfo,
    &nfs41_op_requestdelegation,
    &nfs41_op_returndelegation,
    &nfs41_op_setdaemondebuglevel,
    NULL, /* NFS41_SYSOP_SHUTDOWN */
    NULL
};
static const uint32_t g_upcall_op_table_size = ARRAYSIZE(g_upcall_op_table);


int upcall_parse(
    IN const unsigned char *restrict buffer,
    IN uint32_t length,
    OUT nfs41_upcall *upcall)
{
    int status;
    const nfs41_upcall_op *op;
    DWORD version;
    uint32_t upcall_upcode = 0;

    /*
     * Init generic |upcall| data
     * (Note that the |upcall->args| will be initialized before
     * |op->parse()| below)
     */
    upcall->opcode = 0;
    upcall->status = 0;
    upcall->last_error = 0;
    upcall->root_ref = NULL;
    upcall->state_ref = NULL;

    if (!length) {
        eprintf("empty upcall\n");
        upcall->status = status = 102;
        goto out;
    }

    DPRINTF(2, ("received %d bytes upcall data: processing upcall\n", length));
    if (DPRINTF_LEVEL_ENABLED(4)) {
        print_hexbuf("upcall buffer: ", buffer, length);
    }

    /* parse common elements */
    status = safe_read(&buffer, &length, &version, sizeof(uint32_t));
    if (status) goto out;
    status = safe_read(&buffer, &length, &upcall->kxid, sizeof(KXID));
    if (status) goto out;
    /* |sizeof(enum)| might not be the same as |sizeof(uint32_t)| */
    status = safe_read(&buffer, &length, &upcall_upcode, sizeof(uint32_t));
    if (status) goto out;
    upcall->opcode = upcall_upcode;
    status = safe_read(&buffer, &length, &upcall->root_ref, sizeof(HANDLE));
    if (status) goto out;
    status = safe_read(&buffer, &length, &upcall->state_ref, sizeof(HANDLE));
    if (status) goto out;

    DPRINTF(2,
        ("time=%lld version=%ld kxid=%lld opcode='%s' "
        "root_ref=0x%p state_ref=0x%p\n",
        (long long)time(NULL),
        (long)version,
        (long long)upcall->kxid,
        opcode2string(upcall_upcode),
        upcall->root_ref,
        upcall->state_ref));
    if (version != NFS41D_VERSION) {
        eprintf("received version %ld expecting version %ld\n",
            (long)version, (long)NFS41D_VERSION);
        upcall->status = status = NFSCLIENTDAEMON_VERSION_MISMATCH;
        goto out;
    }
    if (upcall_upcode >= g_upcall_op_table_size) {
        status = ERROR_NOT_SUPPORTED;
        eprintf("upcall_parse: unrecognized upcall opcode %u!\n",
            (unsigned int)upcall_upcode);
        goto out;
    }

    if (upcall->root_ref != INVALID_HANDLE_VALUE)
        nfs41_root_ref(upcall->root_ref);

    if (upcall->state_ref != INVALID_HANDLE_VALUE)
        nfs41_open_state_ref(upcall->state_ref);

    /* parse the operation's arguments */
    op = g_upcall_op_table[upcall_upcode];

    if (op) {
        /*
         * { |NFS41_SYSOP_REPARSE_GET|, |NFS41_SYSOP_UNMOUNT|,
         * |NFS41_SYSOP_FSCTL_RETURN_DELEGATION| } have a 0byte payload,
         * |NFS41_SYSOP_SET_DAEMON_DEBUGLEVEL| has a |ULONG| payload
         */
        if ((upcall_upcode != NFS41_SYSOP_REPARSE_GET) &&
            (upcall_upcode != NFS41_SYSOP_UNMOUNT) &&
            (upcall_upcode != NFS41_SYSOP_SET_DAEMON_DEBUGLEVEL) &&
            (upcall_upcode != NFS41_SYSOP_FSCTL_RETURN_DELEGATION)) {
            EASSERT_MSG(op->arg_size >= sizeof(void*),
                ("upcall->opcode=%u, op->arg_size=%ld\n",
                (unsigned int)upcall_upcode,
                (long)op->arg_size));
        }
        (void)memset(&upcall->args, 0, op->arg_size);
    }

    if (op && op->parse) {
        /* Skip opcalls with 0 payload */
        if ((upcall_upcode != NFS41_SYSOP_REPARSE_GET) &&
            (upcall_upcode != NFS41_SYSOP_UNMOUNT) &&
            (upcall_upcode != NFS41_SYSOP_FSCTL_QUERY_DELEGATION_INFO) &&
            (upcall_upcode != NFS41_SYSOP_FSCTL_REQUEST_DELEGATION) &&
            (upcall_upcode != NFS41_SYSOP_FSCTL_RETURN_DELEGATION)) {
            EASSERT(length > 0);
        }

        status = op->parse(buffer, length, upcall);
        if (status) {
            eprintf("parsing of upcall '%s' failed with %d.\n",
                opcode2string(upcall_upcode), status);
            goto out;
        }
    }
out:
    return status;
}

int upcall_handle(
    IN void *daemon_context,
    IN nfs41_upcall *upcall)
{
    int status = NO_ERROR;
    const nfs41_upcall_op *op;

    op = g_upcall_op_table[upcall->opcode];
    if (op == NULL || op->handle == NULL) {
        status = ERROR_NOT_SUPPORTED;
        eprintf("upcall '%s' missing handle function!\n",
            opcode2string(upcall->opcode));
        goto out;
    }

    upcall->status = op->handle(daemon_context, upcall);
out:
    return status;
}
#pragma warning (disable : 4706) /* assignment within conditional expression */
void upcall_marshall(
    IN nfs41_upcall *upcall,
    OUT unsigned char *buffer,
    IN uint32_t length,
    OUT uint32_t *length_out)
{
    const nfs41_upcall_op *op;
    unsigned char *orig_buf = buffer;
    const uint32_t total = length, orig_len = length;

    /* marshall common elements */
write_downcall:
    length = orig_len;
    buffer = orig_buf;
    safe_write(&buffer, &length, &upcall->kxid, sizeof(upcall->kxid));
    safe_write(&buffer, &length, &upcall->opcode, sizeof(upcall->opcode));
    safe_write(&buffer, &length, &upcall->status, sizeof(upcall->status));
    safe_write(&buffer, &length, &upcall->last_error, sizeof(upcall->last_error));

    if (upcall->status)
        goto out;

    /* marshall the operation's results */
    op = g_upcall_op_table[upcall->opcode];
    if (op && op->marshall) {
        if ((upcall->status = op->marshall(buffer, &length, upcall))) {
            DPRINTF(0,
                ("upcall_marshall: "
                "marshall failed, op='%s' *length=%ld, status=0x%lx\n",
                opcode2string(upcall->opcode),
                (long)length,
                (long)upcall->status));
            goto write_downcall;
        }
    }
out:
    *length_out = total - length;
}

void upcall_cancel(
    IN nfs41_upcall *upcall)
{
    const nfs41_upcall_op *op = g_upcall_op_table[upcall->opcode];
    if (op && op->cancel)
        op->cancel(upcall);
}

void upcall_cleanup(
    IN nfs41_upcall *upcall)
{
    const nfs41_upcall_op *op = g_upcall_op_table[upcall->opcode];
    if (op && op->cleanup && upcall->status != NFSCLIENTDAEMON_VERSION_MISMATCH)
        op->cleanup(upcall);

    if (upcall->state_ref && upcall->state_ref != INVALID_HANDLE_VALUE) {
        nfs41_open_state_deref(upcall->state_ref);
        upcall->state_ref = NULL;
    }
    if (upcall->root_ref && upcall->root_ref != INVALID_HANDLE_VALUE) {
        nfs41_root_deref(upcall->root_ref);
        upcall->root_ref = NULL;
    }
}
