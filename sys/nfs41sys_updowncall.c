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

#ifndef _KERNEL_MODE
#error module requires kernel mode
#endif

#if ((__STDC_VERSION__-0) < 201710L)
#error Code requires ISO C17
#endif

/* FIXME: Why does VS22 need this, but not VC19 ? */
#if _MSC_VER >= 1900
#if defined(_WIN64) && defined(_M_X64)
#ifndef _AMD64_
#define _AMD64_
#endif
#elif defined(_WIN32) && defined(_M_IX86)
#ifndef _X86_
#define _X86_
#endif
#elif defined(_WIN64) && defined(_M_ARM64)
#ifndef _ARM64_
#define _ARM64_
#endif
#elif defined(_WIN32) && defined(_M_ARM)
#ifndef _ARM_
#define _ARM_
#endif
#else
#error Unsupported arch
#endif
#endif /* _MSC_VER >= 1900 */

#define MINIRDR__NAME MRxNFS41
#include <rx.h>
#include <windef.h>
#include <winerror.h>
#include <stdbool.h>

#include <Ntstrsafe.h>

#include "nfs41sys_buildconfig.h"

#include "nfs41_driver.h"
#include "nfs41sys_debug.h"
#include "nfs41_build_features.h"

#include "nfs41sys_driver.h"
#include "nfs41sys_util.h"


static
nfs41_updowncall_entry *nfs41_upcall_allocate_updowncall_entry(
    PNFS41_DEVICE_EXTENSION restrict DevExt)
{
    nfs41_updowncall_entry *e;
#ifdef USE_LOOKASIDELISTEX_FOR_UPDOWNCALLENTRY_MEM
    e = ExAllocateFromLookasideListEx(
        &DevExt->upcall_lookasidelist);

#ifdef LOOKASIDELISTS_STATS
    volatile static long cnt = 0;
    if ((cnt++ % 100) == 0) {
        print_lookasidelist_stat("updowncall_entry_upcall",
            &updowncall_entry_upcall_lookasidelist);
    }
#endif /* LOOKASIDELISTS_STATS */
#else
    e = RxAllocatePoolWithTag(NonPagedPoolNx,
        sizeof(nfs41_updowncall_entry),
        NFS41_MM_POOLTAG_UP);
#endif /* USE_LOOKASIDELISTEX_FOR_UPDOWNCALLENTRY_MEM */

    return e;
}

static
void nfs41_upcall_free_updowncall_entry(nfs41_updowncall_entry *entry)
{
#ifdef USE_LOOKASIDELISTEX_FOR_UPDOWNCALLENTRY_MEM
    PNFS41_DEVICE_EXTENSION restrict DevExt =
        NFS41GetDeviceExtension(nfs41_dev);

    ExFreeToLookasideListEx(&DevExt->upcall_lookasidelist, entry);
#else
    RxFreePool(entry);
#endif /* USE_LOOKASIDELISTEX_FOR_UPDOWNCALLENTRY_MEM */
}

NTSTATUS marshall_unicode_string_as_utf8(
    IN OUT unsigned char **pos,
    IN PCUNICODE_STRING str)
{
    ULONG ActualCount;
    NTSTATUS status;
    PCHAR out_str;

    out_str = ((PCHAR)*pos) + sizeof(USHORT);

    if (str->Length == 0) {
        status = STATUS_SUCCESS;
        ActualCount = 0;
        goto out_copy;
    }

    /*
     * Convert the string directly into the upcall buffer
     * (We assume that the caller has used |unicode_string_length_as_utf8()|
     * to make sure the buffer is big enougth)
     */
    status = RtlUnicodeToUTF8N(out_str, 0xFFFF,
        &ActualCount, str->Buffer, str->Length);
    if (status) {
        print_error("marshall_unicode_string_as_utf8: "
            "RtlUnicodeToUTF8N(str='%wZ',str->Length=%ld) failed with 0x%lx\n",
            str, (long)str->Length, (long)status);
        goto out;
    }


out_copy:
    /* Terminate buffer */
    out_str[ActualCount] = '\0';

    /*
     * Copy size field
     * (string itself was already converted&&written by |RtlUnicodeToUTF8N()|)
     */
    USHORT out_str_len = (USHORT)(ActualCount+1L);
    UPDOWNCALL_MEMCPY(*pos, &out_str_len, sizeof(out_str_len));
    *pos += sizeof(out_str_len);

    /* Add string size to buffer pointer */
    *pos += out_str_len;
out:

    return status;
}

NTSTATUS marshall_unicode_filename_as_utf8(
    IN OUT unsigned char **pos,
    IN PCUNICODE_STRING arg_str)
{
    NTSTATUS status;

#ifdef NFS41_DRIVER_STOMP_CYGWIN_SILLYRENAME_INVALID_UTF16_SEQUENCE_SUPPORT
    if ((arg_str->Buffer != NULL) && (arg_str->Length > 0) &&
        ((memchr(arg_str->Buffer, '\xdc', arg_str->Length) != NULL) ||
        (memchr(arg_str->Buffer, '\xf7', arg_str->Length) != NULL))) {
        UNICODE_STRING dup_str;

        status = RtlDuplicateUnicodeString(0, arg_str, &dup_str);
        if (!NT_SUCCESS(status))
            return status;

        substitute_cygwin_sillyrename_unicode_path(&dup_str);

        DbgP("marshall_unicode_filename_as_utf8: "
            "cygwin sillyrename str='%wZ'\n",
            &dup_str);

        /* FIXME: What about |STATUS_SOME_NOT_MAPPED| ? */
        status = marshall_unicode_string_as_utf8(pos, &dup_str);

        RtlFreeUnicodeString(&dup_str);
    }
    else
#endif /* NFS41_DRIVER_STOMP_CYGWIN_SILLYRENAME_INVALID_UTF16_SEQUENCE_SUPPORT */
    {
        /* FIXME: What about |STATUS_SOME_NOT_MAPPED| ? */
        status = marshall_unicode_string_as_utf8(pos, arg_str);
    }

    return status;
}

NTSTATUS marshal_nfs41_header(
    nfs41_updowncall_entry *entry,
    unsigned char *buf,
    ULONG buf_len,
    ULONG *len)
{
    NTSTATUS status = STATUS_SUCCESS;
    ULONG header_len = 0;
    unsigned char *tmp = buf;

    header_len = sizeof(entry->version) + sizeof(entry->kxid) +
        sizeof(entry->opcode) + 2 * sizeof(HANDLE);
    if (header_len > buf_len) {
        DbgP("marshal_nfs41_header: "
            "upcall buffer too small: header_len(=%ld) > buf_len(=%ld)\n",
            (long)header_len, (long)buf_len);
        status = STATUS_INSUFFICIENT_RESOURCES;
        goto out;
    }

    *len = header_len;

    UPDOWNCALL_MEMCPY(tmp, &entry->version, sizeof(entry->version));
    tmp += sizeof(entry->version);
    UPDOWNCALL_MEMCPY(tmp, &entry->kxid, sizeof(entry->kxid));
    tmp += sizeof(entry->kxid);
    UPDOWNCALL_MEMCPY(tmp, &entry->opcode, sizeof(entry->opcode));
    tmp += sizeof(entry->opcode);
    UPDOWNCALL_MEMCPY(tmp, &entry->session, sizeof(HANDLE));
    tmp += sizeof(HANDLE);
    UPDOWNCALL_MEMCPY(tmp, &entry->open_state, sizeof(HANDLE));
    tmp += sizeof(HANDLE);

    *len = (ULONG)(tmp - buf);
    if (*len != header_len) {
        DbgP("marshal_nfs41_header: *len(=%ld) != header_len(=%ld)\n",
            (long)*len, (long)header_len);
        status = STATUS_INSUFFICIENT_RESOURCES;
        goto out;
    }

#ifdef DEBUG_MARSHAL_HEADER
    DbgP("[upcall hdr] kxid=%lld op='%s'%s filename='%wZ' vers=%d "
        "sess=0x%p open_state=0x%p\n",
        (long long)entry->kxid,
        opcode2string(entry->opcode),
        (entry->async_op?"(async)":""),
        entry->filename,
        (int)entry->version,
        entry->session,
        entry->open_state);
#endif /* DEBUG_MARSHAL_HEADER */
out:
    return status;
}

static void unmarshal_nfs41_header(
    updowncall_entry_header *restrict tmp,
    const unsigned char *restrict *restrict buf)
{
    UPDOWNCALL_MEMCPY(&tmp->kxid, *buf, sizeof(tmp->kxid));
    *buf += sizeof(tmp->kxid);
    UPDOWNCALL_MEMCPY(&tmp->opcode, *buf, sizeof(tmp->opcode));
    *buf += sizeof(tmp->opcode);
    UPDOWNCALL_MEMCPY(&tmp->status, *buf, sizeof(tmp->status));
    *buf += sizeof(tmp->status);
    UPDOWNCALL_MEMCPY(&tmp->errno, *buf, sizeof(tmp->errno));
    *buf += sizeof(tmp->errno);
#ifdef DEBUG_MARSHAL_HEADER
    DbgP("[downcall hdr] "
        "kxid=%lld op='%s' status=0x%lx errno=%d\n",
        (long long)tmp->kxid,
        opcode2string(tmp->opcode),
        (long)tmp->status,
        tmp->errno);
#endif
}

void unmarshal_nfs41_attrget(
    nfs41_updowncall_entry *cur,
    PVOID attr_value,
    ULONG *attr_len,
    const unsigned char *restrict *restrict buf,
    BOOL copy_partial)
{
    ULONG buf_len;

    UPDOWNCALL_MEMCPY(&buf_len, *buf, sizeof(buf_len));
    *buf += sizeof(ULONG);

    if (copy_partial) {
        if (buf_len > *attr_len) {
            cur->status = STATUS_BUFFER_OVERFLOW;
            buf_len = *attr_len;
        }
    }
    else {
        if (buf_len > *attr_len) {
            cur->status = STATUS_BUFFER_TOO_SMALL;
            return;
        }
    }

    *attr_len = buf_len;
    UPDOWNCALL_MEMCPY(attr_value, *buf, buf_len);
    *buf += buf_len;
}

void unmarshal_nfs41_getchangeattr(
    nfs41_updowncall_entry *cur,
    PULONGLONG dest_buf,
    const unsigned char *restrict *restrict buf)
{
    UPDOWNCALL_MEMCPY(dest_buf, *buf, sizeof(*dest_buf));
    *buf += sizeof(*dest_buf);
#ifdef DEBUG_MARSHAL_DETAIL
    DbgP("unmarshal_nfs41_getchangeattr: "
        "returned changeattr=%llu\n", *dest_buf);
#endif
}

NTSTATUS handle_upcall(
    IN unsigned char *restrict pbOut,
    IN ULONG cbOut,
    IN nfs41_updowncall_entry *restrict entry,
    OUT ULONG *restrict len)
{
    NTSTATUS status = STATUS_SUCCESS;

#ifdef NFS41_DRIVER_STABILITY_HACKS
    /*
     * Workaround for random crashes like this while compiling
     * the "gcc" compiler with a highly-parallel build.
     * Stack trace usually looks like this:
     * ---- snip ----
     * nt!SeTokenCanImpersonate+0x47
     * nt!PsImpersonateClient+0x126
     * nt!SeImpersonateClientEx+0x35
     * nfs41_driver!handle_upcall+0x59 [C:\cygwin64\home\roland_mainz\work\msnfs41_uidmapping\ms-nfs41-client\sys\nfs41_driver.c @ 1367]
     * nfs41_driver!nfs41_upcall+0xe7 [C:\cygwin64\home\roland_mainz\work\msnfs41_uidmapping\ms-nfs41-client\sys\nfs41_driver.c @ 1578]
     * nfs41_driver!nfs41_DevFcbXXXControlFile+0x128 [C:\cygwin64\home\roland_mainz\work\msnfs41_uidmapping\ms-nfs41-client\sys\nfs41_driver.c @ 2418]
     * nfs41_driver!RxXXXControlFileCallthru+0x76 [base\fs\rdr2\rdbss\ntdevfcb.c @ 130]
     * nfs41_driver!RxCommonDevFCBIoCtl+0x58 [base\fs\rdr2\rdbss\ntdevfcb.c @ 491]
     * nfs41_driver!RxFsdCommonDispatch+0x442 [base\fs\rdr2\rdbss\ntfsd.c @ 848]
     * nfs41_driver!RxFsdDispatch+0xfd [base\fs\rdr2\rdbss\ntfsd.c @ 442]
     * nfs41_driver!nfs41_FsdDispatch+0x67 [C:\cygwin64\home\roland_mainz\work\msnfs41_uidmapping\ms-nfs41-client\sys\nfs41_driver.c @ 6863]
     * nt!IofCallDriver+0x55
     * mup!MupiCallUncProvider+0xb8
     * mup!MupStateMachine+0x59
     * mup!MupFsdIrpPassThrough+0x17e
     * nt!IofCallDriver+0x55
     * FLTMGR!FltpDispatch+0xd6
     * nt!IofCallDriver+0x55
     * nt!IopSynchronousServiceTail+0x34c
     * nt!IopXxxControlFile+0xd13
     * nt!NtDeviceIoControlFile+0x56
     * nt!KiSystemServiceCopyEnd+0x25
     * ntdll!NtDeviceIoControlFile+0x14
     * KERNELBASE!DeviceIoControl+0x6b
     * KERNEL32!DeviceIoControlImplementation+0x81
     * nfsclientdaemon+0xc7b14
     * nfsclientdaemon+0xc79fb
     * nfsclientdaemon+0x171e80
     * KERNEL32!BaseThreadInitThunk+0x14
     * ntdll!RtlUserThreadStart+0x21
     * ---- snip ----
     */
    __try {
        status = SeImpersonateClientEx(entry->psec_ctx, NULL);
    } __except(EXCEPTION_EXECUTE_HANDLER) {
        NTSTATUS code;
        code = GetExceptionCode();
        print_error("handle_upcall: Call to SeImpersonateClientEx() "
            "failed due to exception 0x%lx\n", (long)code);
        status = STATUS_INTERNAL_ERROR;
    }
#else
    status = SeImpersonateClientEx(entry->psec_ctx, NULL);
#endif /* NFS41_DRIVER_STABILITY_HACKS */
    if (status != STATUS_SUCCESS) {
        print_error("handle_upcall: "
            "SeImpersonateClientEx() failed 0x%lx\n", (long)status);
        goto out;
    }

    switch(entry->opcode) {
    case NFS41_SYSOP_SET_DAEMON_DEBUGLEVEL:
        status = marshal_nfs41_set_daemon_debuglevel(entry, pbOut, cbOut, len);
        break;
    case NFS41_SYSOP_SHUTDOWN:
        status = marshal_nfs41_shutdown(entry, pbOut, cbOut, len);
        (void)KeSetEvent(&entry->cond, IO_NFS41FS_INCREMENT, FALSE);
        break;
    case NFS41_SYSOP_MOUNT:
        status = marshal_nfs41_mount(entry, pbOut, cbOut, len);
        break;
    case NFS41_SYSOP_UNMOUNT:
        status = marshal_nfs41_unmount(entry, pbOut, cbOut, len);
        break;
    case NFS41_SYSOP_OPEN:
        status = marshal_nfs41_open(entry, pbOut, cbOut, len);
        break;
    case NFS41_SYSOP_COLLAPSE_OPEN:
        status = marshal_nfs41_collapse_open(entry, pbOut, cbOut, len);
        break;
    case NFS41_SYSOP_CLEANUP_FOBX:
        status = marshal_nfs41_cleanup_fobx(entry, pbOut, cbOut, len);
        break;
    case NFS41_SYSOP_READ:
        status = marshal_nfs41_rw(entry, pbOut, cbOut, len);
        break;
    case NFS41_SYSOP_WRITE:
        status = marshal_nfs41_rw(entry, pbOut, cbOut, len);
        break;
    case NFS41_SYSOP_LOCK:
        status = marshal_nfs41_lock(entry, pbOut, cbOut, len);
        break;
    case NFS41_SYSOP_UNLOCK:
        status = marshal_nfs41_unlock(entry, pbOut, cbOut, len);
        break;
    case NFS41_SYSOP_CLOSE:
        status = marshal_nfs41_close(entry, pbOut, cbOut, len);
        break;
    case NFS41_SYSOP_DIR_QUERY:
        status = marshal_nfs41_dirquery(entry, pbOut, cbOut, len);
        break;
    case NFS41_SYSOP_FILE_QUERY:
        status = marshal_nfs41_filequery(entry, pbOut, cbOut, len);
        break;
    case NFS41_SYSOP_FILE_SET:
    case NFS41_SYSOP_FILE_SET_AT_CLEANUP:
        status = marshal_nfs41_fileset(entry, pbOut, cbOut, len);
        break;
    case NFS41_SYSOP_EA_SET:
        status = marshal_nfs41_easet(entry, pbOut, cbOut, len);
        break;
    case NFS41_SYSOP_EA_GET:
        status = marshal_nfs41_eaget(entry, pbOut, cbOut, len);
        break;
    case NFS41_SYSOP_REPARSE_GET:
        status = marshal_nfs41_reparse_get(entry, pbOut, cbOut, len);
        break;
    case NFS41_SYSOP_REPARSE_SET:
        status = marshal_nfs41_reparse_set(entry, pbOut, cbOut, len);
        break;
    case NFS41_SYSOP_VOLUME_QUERY:
        status = marshal_nfs41_volume(entry, pbOut, cbOut, len);
        break;
    case NFS41_SYSOP_ACL_QUERY:
        status = marshal_nfs41_getacl(entry, pbOut, cbOut, len);
        break;
    case NFS41_SYSOP_ACL_SET:
        status = marshal_nfs41_setacl(entry, pbOut, cbOut, len);
        break;
    case NFS41_SYSOP_FSCTL_QUERYALLOCATEDRANGES:
        status = marshal_nfs41_queryallocatedranges(entry,
            pbOut, cbOut, len);
        break;
    case NFS41_SYSOP_FSCTL_SET_ZERO_DATA:
        status = marshal_nfs41_setzerodata(entry,
            pbOut, cbOut, len);
        break;
    case NFS41_SYSOP_FSCTL_DUPLICATE_DATA:
    case NFS41_SYSOP_FSCTL_OFFLOAD_DATACOPY:
        status = marshal_nfs41_duplicatedata(entry,
            pbOut, cbOut, len);
        break;
    case NFS41_SYSOP_FSCTL_QUERY_IDMAP_INFO:
        status = marshal_nfs41_queryidmapinfo(entry,
            pbOut, cbOut, len);
        break;
    case NFS41_SYSOP_FSCTL_QUERY_DELEGATION_INFO:
        status = marshal_nfs41_querydelegationinfo(entry,
            pbOut, cbOut, len);
        break;
    case NFS41_SYSOP_FSCTL_REQUEST_DELEGATION:
        status = marshal_nfs41_requestdelegation(entry,
            pbOut, cbOut, len);
        break;
    case NFS41_SYSOP_FSCTL_RETURN_DELEGATION:
        status = marshal_nfs41_header(entry, pbOut, cbOut, len);
        break;
    default:
        status = STATUS_INVALID_PARAMETER;
        print_error("handle_upcall: Unknown nfs41 ops %d\n",
            (int)entry->opcode);
        break;
    }

    // if (status == STATUS_SUCCESS)
    //     print_hexbuf("upcall buffer", pbOut, *len);

out:
    return status;
}

NTSTATUS nfs41_UpcallCreate(
    IN PNFS41_DEVICE_EXTENSION restrict DevExt,
    IN nfs41_opcodes opcode,
    IN PSECURITY_CLIENT_CONTEXT clnt_sec_ctx,
    IN HANDLE session,
    IN HANDLE open_state,
    IN DWORD version,
    IN PUNICODE_STRING filename,
    OUT nfs41_updowncall_entry **entry_out)
{
    NTSTATUS status = STATUS_SUCCESS;
    nfs41_updowncall_entry *entry;
    SECURITY_SUBJECT_CONTEXT sec_ctx;
    SECURITY_QUALITY_OF_SERVICE sec_qos;

    entry = nfs41_upcall_allocate_updowncall_entry(DevExt);
    if (entry == NULL) {
        status = STATUS_INSUFFICIENT_RESOURCES;
        goto out;
    }

    RtlZeroMemory(entry, sizeof(nfs41_updowncall_entry));
    entry->kxid = InterlockedIncrement64(&DevExt->kxid);
    entry->opcode = opcode;
    entry->state = NFS41_WAITING_FOR_UPCALL;
    entry->session = session;
    entry->open_state = open_state;
    entry->version = version;
    if (filename && filename->Length) entry->filename = filename;
    else if (filename && !filename->Length) entry->filename = (PUNICODE_STRING)&SLASH;
    else entry->filename = (PUNICODE_STRING)&EMPTY_STRING;
    /*XXX KeInitializeEvent will bugcheck under verifier if allocated
     * from PagedPool? */
    KeInitializeEvent(&entry->cond, SynchronizationEvent, FALSE);
    ExInitializeFastMutex(&entry->lock);

    if (clnt_sec_ctx == NULL) {
        SeCaptureSubjectContext(&sec_ctx);
        SeLockSubjectContext(&sec_ctx);

        sec_qos.ContextTrackingMode = SECURITY_STATIC_TRACKING;
        sec_qos.ImpersonationLevel = SecurityImpersonation;
        sec_qos.Length = sizeof(SECURITY_QUALITY_OF_SERVICE);
        sec_qos.EffectiveOnly = 0;
        entry->psec_ctx = &entry->sec_ctx;
        /*
         * Arg |ServerIsRemote| must be |FALSE|, otherwise processes
         * like Cygwin setup-x86_64.exe can fail during "Activation
         * Context" creation in
         * |SeCreateClientSecurityFromSubjectContext()| with
         * |STATUS_BAD_IMPERSONATION_LEVEL|
         */
        status = SeCreateClientSecurityFromSubjectContext(&sec_ctx, &sec_qos,
                    FALSE, entry->psec_ctx);
        if (status != STATUS_SUCCESS) {
            print_error("nfs41_UpcallCreate: "
                "SeCreateClientSecurityFromSubjectContext() "
                "failed with 0x%lx\n",
                (long)status);
            nfs41_upcall_free_updowncall_entry(entry);
            entry = NULL;
        }

        SeUnlockSubjectContext(&sec_ctx);
        SeReleaseSubjectContext(&sec_ctx);
    } else {
        entry->psec_ctx = clnt_sec_ctx;
    }

    if (entry && entry->psec_ctx) {
        /*
         * Refcount client token (as |entry->psec_ctx_clienttoken|)
         * during lifetime of this |updowncall_entry| to avoid
         * crashes during |SeImpersonateClientEx()| if the
         * calling client thread exits.
         */
        entry->psec_ctx_clienttoken = entry->psec_ctx->ClientToken;
        ObReferenceObject(entry->psec_ctx_clienttoken);
    }

    if (entry) {
        /* Clear fields used for memory mappings */
        switch(entry->opcode) {
            case NFS41_SYSOP_WRITE:
            case NFS41_SYSOP_READ:
                entry->u.ReadWrite.buf = NULL;
                break;
            case NFS41_SYSOP_DIR_QUERY:
                entry->u.QueryFile.mdl_buf = NULL;
                entry->u.QueryFile.mdl = NULL;
                break;
            case NFS41_SYSOP_OPEN:
                entry->u.Open.EaBuffer = NULL;
                entry->u.Open.EaMdl = NULL;
                break;
            case NFS41_SYSOP_FSCTL_QUERYALLOCATEDRANGES:
                entry->u.QueryAllocatedRanges.Buffer = NULL;
                entry->u.QueryAllocatedRanges.BufferMdl = NULL;
                break;
            case NFS41_SYSOP_FSCTL_QUERY_IDMAP_INFO:
                entry->u.QueryIdmapInfo.Buffer = NULL;
                entry->u.QueryIdmapInfo.BufferMdl = NULL;
                break;
        }
    }

    *entry_out = entry;
out:
    return status;
}

void nfs41_UpcallDestroy(nfs41_updowncall_entry *entry)
{
    if (!entry)
        return;

    KeClearEvent(&entry->cond);

    if (entry->psec_ctx_clienttoken) {
        ObDereferenceObject(entry->psec_ctx_clienttoken);
    }

    if (entry->psec_ctx == &entry->sec_ctx) {
        SeDeleteClientSecurity(entry->psec_ctx);
    }
    entry->psec_ctx = NULL;

    nfs41_upcall_free_updowncall_entry(entry);
}


NTSTATUS nfs41_UpcallWaitForReply(
    IN PNFS41_DEVICE_EXTENSION restrict DevExt,
    IN nfs41_updowncall_entry *entry,
    IN LONGLONG secs)
{
    NTSTATUS status = STATUS_SUCCESS;

    FsRtlEnterFileSystem();

    /*
     * |entry->timeout_secs| can be increased by |nfs41_delaykxid()| from
     * another userland thread!
     */
    entry->timeout_secs = (LONG)secs;

    nfs41_AddEntry(DevExt->upcalllist.lock, DevExt->upcalllist, entry);
    (void)KeSetEvent(&DevExt->upcallEvent, IO_NFS41FS_INCREMENT, FALSE);

    if (entry->async_op)
        goto out;

    const ULONG tickIncrement = KeQueryTimeIncrement();

    LARGE_INTEGER startTicks, currTicks;
    KeQueryTickCount(&startTicks);

    LARGE_INTEGER timeout;
    timeout.QuadPart =
        RELATIVE(SECONDS(InterlockedAdd(&entry->timeout_secs, 0)));

retry_wait:
    status = KeWaitForSingleObject(&entry->cond, Executive,
                UserMode, FALSE, &timeout);

    print_wait_status(0, "[downcall]", status,
        opcode2string(entry->opcode), entry,
        entry->kxid);

    switch(status) {
    case STATUS_SUCCESS:
        break;
    case STATUS_TIMEOUT:
    case STATUS_USER_APC:
    case STATUS_ALERTED:
        bool done_processing;

        /* Check whether the daemon finished processing this request */
        ExAcquireFastMutexUnsafe(&entry->lock);
        done_processing = (entry->state == NFS41_DONE_PROCESSING)?true:false;
        ExReleaseFastMutexUnsafe(&entry->lock);

        if (done_processing) {
            DbgP("nfs41_UpcallWaitForReply: KeWaitForSingleObject() "
                "returned status(=0x%lx), "
                "entry(=0x%p)=(kxid=%lld,opcode='%s',"
                "state==NFS41_DONE_PROCESSING)\n",
                (long)status,
                entry,
                (long long)entry->kxid,
                opcode2string(entry->opcode));
            status = STATUS_SUCCESS;
            break;
        }

        /*
         * Check for timeout here, because...
         * 1. ... |KeWaitForSingleObject()| does not
         * decrement the timout value.
         * This prevents endless retry loops in case of APC storms or
         * that the calling thread is in the process of being terminated.
         * 2. ... |nfs41_delaykxid()| might have increased the timeout
         */
        KeQueryTickCount(&currTicks);
        if (((currTicks.QuadPart - startTicks.QuadPart) * tickIncrement) <=
            SECONDS(InterlockedAdd(&entry->timeout_secs, 0))) {
            DbgP("nfs41_UpcallWaitForReply: KeWaitForSingleObject() "
                "returned status(=0x%lx), "
                "retry waiting for entry(=0x%p)=(kxid=%lld,opcode='%s')\n",
                (long)status,
                entry,
                (long long)entry->kxid,
                opcode2string(entry->opcode));
            goto retry_wait;
        }
        /* fall-through */
    default:
        ExAcquireFastMutexUnsafe(&entry->lock);
        /*
         * Last chance, check whether the daemon finished processing the request...
         */
        if (entry->state == NFS41_DONE_PROCESSING) {
            ExReleaseFastMutexUnsafe(&entry->lock);
            status = STATUS_SUCCESS;
            break;
        }

        /*
         * Abandon request |entry| ...
         */
        DbgP("[upcall] abandoning '%s' entry=0x%p kxid=%lld\n",
            opcode2string(entry->opcode),
            entry,
            (long long)entry->kxid);
        entry->state = NFS41_NOT_WAITING;
        ExReleaseFastMutexUnsafe(&entry->lock);
        goto out;
    }
    nfs41_RemoveEntry(DevExt->downcalllist.lock, entry);

out:
    FsRtlExitFileSystem();

    if (status == STATUS_TIMEOUT)
        status = STATUS_NETWORK_UNREACHABLE;

    return status;
}

NTSTATUS nfs41_upcall(
    IN PNFS41_DEVICE_EXTENSION restrict DevExt,
    OUT unsigned char *restrict outbuf,
    IN ULONG outbuf_len,
    OUT ULONG_PTR *restrict informationtoreturn)
{
    NTSTATUS status = STATUS_SUCCESS;
    ULONG len = 0;
    PLIST_ENTRY pEntry = NULL;

    FsRtlEnterFileSystem();

process_upcall:
    nfs41_RemoveFirst(DevExt->upcalllist.lock, DevExt->upcalllist, pEntry);
    if (pEntry) {
        nfs41_updowncall_entry *entry;

        entry = (nfs41_updowncall_entry *)CONTAINING_RECORD(pEntry,
                    nfs41_updowncall_entry, next);
        ExAcquireFastMutexUnsafe(&entry->lock);
        nfs41_AddEntry(DevExt->downcalllist.lock,
            DevExt->downcalllist, entry);
        status = handle_upcall(outbuf, outbuf_len, entry, &len);
        if (status == STATUS_SUCCESS &&
                entry->state == NFS41_WAITING_FOR_UPCALL)
            entry->state = NFS41_WAITING_FOR_DOWNCALL;
        ExReleaseFastMutexUnsafe(&entry->lock);
        if (status) {
            entry->status = status;
            (void)KeSetEvent(&entry->cond, IO_NFS41FS_INCREMENT, FALSE);
            *informationtoreturn = 0;
        } else
            *informationtoreturn = len;
    }
    else {
        status = KeWaitForSingleObject(&DevExt->upcallEvent,
            Executive, UserMode, TRUE, (PLARGE_INTEGER)NULL);
        print_wait_status(0, "[upcall]", status, NULL, NULL, 0);
        switch (status) {
            case STATUS_SUCCESS:
                goto process_upcall;
            case STATUS_USER_APC:
            case STATUS_ALERTED:
                DbgP("nfs41_upcall: KeWaitForSingleObject() "
                    "returned status(=0x%lx)\n",
                    (long)status);
                goto out;
            default:
                DbgP("nfs41_upcall: KeWaitForSingleObject() "
                    "returned UNEXPECTED status(=0x%lx)\n",
                    (long)status);
                goto out;
        }
    }

out:
    FsRtlExitFileSystem();

    return status;
}

NTSTATUS nfs41_downcall(
    IN PNFS41_DEVICE_EXTENSION restrict DevExt,
    IN const unsigned char *restrict inbuf,
    IN ULONG inbuf_len)
{
    NTSTATUS status = STATUS_SUCCESS;
    const unsigned char *inbuf_orig;
    PLIST_ENTRY pEntry;
    updowncall_entry_header header_tmp;
    nfs41_updowncall_entry *cur = NULL;
    bool found = false;

    inbuf_orig = inbuf;

    FsRtlEnterFileSystem();

#ifdef DEBUG_PRINT_DOWNCALL_HEXBUF
    print_hexbuf("downcall buffer", inbuf, inbuf_len);
#endif /* DEBUG_PRINT_DOWNCALL_HEXBUF */

    unmarshal_nfs41_header(&header_tmp, &inbuf);

    ExAcquireFastMutexUnsafe(&DevExt->downcalllist.lock);
    pEntry = &DevExt->downcalllist.head;
    pEntry = pEntry->Flink;
    while (pEntry != NULL) {
        cur = (nfs41_updowncall_entry *)CONTAINING_RECORD(pEntry,
                nfs41_updowncall_entry, next);
        if (cur->kxid == header_tmp.kxid) {
            found = true;
            break;
        }
        if (pEntry->Flink == &DevExt->downcalllist.head)
            break;
        pEntry = pEntry->Flink;
    }

    if (found) {
        ExAcquireFastMutexUnsafe(&cur->lock);
    }

    ExReleaseFastMutexUnsafe(&DevExt->downcalllist.lock);
    SeStopImpersonatingClient();
    if (!found) {
        print_error("nfs41_downcall: Did not find kxid=%lld entry\n",
            (long long)header_tmp.kxid);
        status = STATUS_NOT_FOUND;
        goto out_free;
    }

    if (cur->state == NFS41_NOT_WAITING) {
        DbgP("nfs41_downcall: "
            "Nobody is waiting for this request (kxid=%lld)!\n",
            (long long)cur->kxid);
        switch(cur->opcode) {
        case NFS41_SYSOP_WRITE:
        case NFS41_SYSOP_READ:
            if (cur->u.ReadWrite.buf) {
                (void)nfs41_UnmapLockedKernelPagesInNfsDaemonAddressSpace(
                    cur->u.ReadWrite.buf,
                    cur->u.ReadWrite.MdlAddress);
                cur->u.ReadWrite.buf = NULL;
            }
            break;
        case NFS41_SYSOP_DIR_QUERY:
            if (cur->u.QueryFile.mdl) {
                (void)nfs41_UnmapLockedKernelPagesInNfsDaemonAddressSpace(
                    cur->u.QueryFile.mdl_buf,
                    cur->u.QueryFile.mdl);
                cur->u.QueryFile.mdl_buf = NULL;
                cur->u.QueryFile.mdl = NULL;
            }
            break;
        case NFS41_SYSOP_OPEN:
            if (cur->u.Open.EaMdl) {
                (void)nfs41_UnmapLockedKernelPagesInNfsDaemonAddressSpace(
                    cur->u.Open.EaBuffer,
                    cur->u.Open.EaMdl);
                (void)nfs41_UnlockKernelPages(cur->u.Open.EaMdl);
                IoFreeMdl(cur->u.Open.EaMdl);
                cur->u.Open.EaBuffer = NULL;
                cur->u.Open.EaMdl = NULL;
            }
            break;
        case NFS41_SYSOP_FSCTL_QUERYALLOCATEDRANGES:
            if (cur->u.QueryAllocatedRanges.BufferMdl) {
                (void)nfs41_UnmapLockedKernelPagesInNfsDaemonAddressSpace(
                    cur->u.QueryAllocatedRanges.Buffer,
                    cur->u.QueryAllocatedRanges.BufferMdl);
                (void)nfs41_UnlockKernelPages(
                    cur->u.QueryAllocatedRanges.BufferMdl);
                IoFreeMdl(cur->u.QueryAllocatedRanges.BufferMdl);
                cur->u.QueryAllocatedRanges.Buffer = NULL;
                cur->u.QueryAllocatedRanges.BufferMdl = NULL;
            }
            break;
        case NFS41_SYSOP_FSCTL_QUERY_IDMAP_INFO:
            if (cur->u.QueryIdmapInfo.BufferMdl) {
                (void)nfs41_UnmapLockedKernelPagesInNfsDaemonAddressSpace(
                    cur->u.QueryIdmapInfo.Buffer,
                    cur->u.QueryIdmapInfo.BufferMdl);
                (void)nfs41_UnlockKernelPages(
                    cur->u.QueryIdmapInfo.BufferMdl);
                IoFreeMdl(cur->u.QueryIdmapInfo.BufferMdl);
                cur->u.QueryIdmapInfo.Buffer = NULL;
                cur->u.QueryIdmapInfo.BufferMdl = NULL;
            }
            break;
#ifdef NFS41_DRIVER_MARK_OVERWRITTEN_LINKRENAME_DST_PATH_SRVOPEN_AS_STALE
        case NFS41_SYSOP_FILE_SET:
        case NFS41_SYSOP_FILE_SET_AT_CLEANUP:
            if ((cur->u.SetFile.InfoClass == FileRenameInformation) ||
                (cur->u.SetFile.InfoClass == FileLinkInformation)) {
                if (cur->u.SetFile.linkrename_stale_dst.path.Buffer != NULL) {
                    RtlFreeUnicodeString(
                        &cur->u.SetFile.linkrename_stale_dst.path);
                    cur->u.SetFile.linkrename_stale_dst.path.Buffer = NULL;
                }
            }
            break;
#endif /* NFS41_DRIVER_MARK_OVERWRITTEN_LINKRENAME_DST_PATH_SRVOPEN_AS_STALE */
        }
        ExReleaseFastMutexUnsafe(&cur->lock);
        nfs41_RemoveEntry(DevExt->downcalllist.lock, cur);
        nfs41_UpcallDestroy(cur);
        status = STATUS_UNSUCCESSFUL;
        goto out_free;
    }
    cur->state = NFS41_DONE_PROCESSING;
    cur->status = header_tmp.status;
    cur->errno = header_tmp.errno;
    status = STATUS_SUCCESS;

    if (!header_tmp.status) {
        switch (header_tmp.opcode) {
        case NFS41_SYSOP_MOUNT:
            unmarshal_nfs41_mount(cur, &inbuf);
            break;
        case NFS41_SYSOP_WRITE:
        case NFS41_SYSOP_READ:
            status = unmarshal_nfs41_rw(cur, &inbuf);
            break;
        case NFS41_SYSOP_OPEN:
            status = unmarshal_nfs41_open(cur, &inbuf);
            break;
        case NFS41_SYSOP_DIR_QUERY:
            status = unmarshal_nfs41_dirquery(cur, &inbuf);
            break;
        case NFS41_SYSOP_FILE_QUERY:
            unmarshal_nfs41_getattr(cur, &inbuf);
            break;
        case NFS41_SYSOP_EA_GET:
            unmarshal_nfs41_eaget(cur, &inbuf);
            break;
        case NFS41_SYSOP_REPARSE_GET:
            unmarshal_nfs41_get_reparse(cur, &inbuf);
            break;
        case NFS41_SYSOP_REPARSE_SET:
            unmarshal_nfs41_set_reparse(cur, &inbuf);
            break;
        case NFS41_SYSOP_VOLUME_QUERY:
            unmarshal_nfs41_volume(cur, &inbuf);
            break;
        case NFS41_SYSOP_ACL_QUERY:
            status = unmarshal_nfs41_getacl(cur, &inbuf);
            break;
        case NFS41_SYSOP_ACL_SET:
            status = unmarshal_nfs41_setacl(cur, &inbuf);
            break;
        case NFS41_SYSOP_FILE_SET:
        case NFS41_SYSOP_FILE_SET_AT_CLEANUP:
            status = unmarshal_nfs41_setattr(cur, &inbuf);
            break;
        case NFS41_SYSOP_EA_SET:
            unmarshal_nfs41_getchangeattr(cur, &cur->changeattr, &inbuf);
            break;
        case NFS41_SYSOP_FSCTL_QUERYALLOCATEDRANGES:
            unmarshal_nfs41_queryallocatedranges(cur, &inbuf);
            break;
        case NFS41_SYSOP_FSCTL_SET_ZERO_DATA:
            unmarshal_nfs41_setzerodata(cur, &inbuf);
            break;
        case NFS41_SYSOP_FSCTL_DUPLICATE_DATA:
        case NFS41_SYSOP_FSCTL_OFFLOAD_DATACOPY:
            unmarshal_nfs41_duplicatedata(cur, &inbuf);
            break;
        case NFS41_SYSOP_FSCTL_QUERY_IDMAP_INFO:
            unmarshal_nfs41_queryidmapinfo(cur, &inbuf);
            break;
        case NFS41_SYSOP_FSCTL_QUERY_DELEGATION_INFO:
            unmarshal_nfs41_querydelegationinfo(cur, &inbuf);
            break;
        case NFS41_SYSOP_FSCTL_REQUEST_DELEGATION:
            unmarshal_nfs41_requestdelegation(cur, &inbuf);
            break;
        case NFS41_SYSOP_FSCTL_RETURN_DELEGATION:
        case NFS41_SYSOP_SET_DAEMON_DEBUGLEVEL:
        case NFS41_SYSOP_SHUTDOWN:
            /* no unmarshal function */
            break;
        }

        /*
         * Verify that we really read all bytes send by the userland daemon!
         *
         * (|NFS41_SYSOP_VOLUME_QUERY| and getting |FileStreamInformation| are
         * exempt from this test, because most volume queries and
         * |FileStreamInformation| allows partial reads from |inbuf| if the
         * caller passes a buffer which is too small)
         */
        ULONG bytesread_from_inbuf = (ULONG)(inbuf - inbuf_orig);
        if ((header_tmp.opcode != NFS41_SYSOP_VOLUME_QUERY) &&
            (!((header_tmp.opcode == NFS41_SYSOP_FILE_QUERY) &&
                (cur->u.QueryFile.InfoClass == FileStreamInformation))) &&
            (bytesread_from_inbuf != inbuf_len)) {
            print_error("nfs41_downcall: ASSERT: '%s' (kxid=%lld): "
                "(inbuf(=0x%p)-inbuf_orig(=0x%p))(=%ld) != inbuf_len(=%ld), "
                "cur->status=%d\n",
                opcode2string(header_tmp.opcode),
                (long long)cur->kxid,
                inbuf,
                inbuf_orig,
                (long)bytesread_from_inbuf,
                (long)inbuf_len,
                cur->status);
            status = STATUS_BUFFER_OVERFLOW;
        }
    }
    ExReleaseFastMutexUnsafe(&cur->lock);
    if (cur->async_op) {
        switch (cur->opcode) {
            case NFS41_SYSOP_WRITE:
            case NFS41_SYSOP_READ:
                if (cur->status == STATUS_SUCCESS) {
                    cur->u.ReadWrite.rxcontext->StoredStatus =
                        STATUS_SUCCESS;
                    cur->u.ReadWrite.rxcontext->InformationToReturn =
                        cur->u.ReadWrite.buf_len;
                    if (cur->opcode == NFS41_SYSOP_WRITE) {
                        PNFS41_FCB nfs41_fcb = NFS41GetFcbExtension(
                            cur->u.ReadWrite.rxcontext->pFcb);

                        nfs41_fcb->changeattr = cur->changeattr;
                    }
                } else {
                    cur->u.ReadWrite.rxcontext->StoredStatus =
                        map_readwrite_errors(cur->status);
                    cur->u.ReadWrite.rxcontext->InformationToReturn = 0;
                }
                nfs41_RemoveEntry(DevExt->downcalllist.lock, cur);
                RxLowIoCompletion(cur->u.ReadWrite.rxcontext);
                nfs41_UpcallDestroy(cur);
                break;
            default:
                print_error("nfs41_downcall: kxid=%lld "
                    "unknown async opcode=%d ####\n",
                    (long long)cur->kxid, (int)cur->opcode);
                break;
        }
    } else {
        (void)KeSetEvent(&cur->cond, IO_NFS41FS_INCREMENT, FALSE);
    }

out_free:
    FsRtlExitFileSystem();

    return status;
}

NTSTATUS nfs41_delaykxid(
    IN PRX_CONTEXT RxContext)
{
    PNFS41_DEVICE_EXTENSION restrict DevExt =
        NFS41GetDeviceExtensionFromRxContext(RxContext);
    NTSTATUS status = STATUS_SUCCESS;
    PLOWIO_CONTEXT LowIoContext = &RxContext->LowIoContext;
    ULONG inbuf_len = LowIoContext->ParamsFor.IoCtl.InputBufferLength;
    const unsigned char *inbuf;
    const unsigned char *inbuf_orig;
    PLIST_ENTRY pEntry;
    nfs41_updowncall_entry *cur = NULL;
    bool found = false;

    FsRtlEnterFileSystem();

    inbuf = inbuf_orig = LowIoContext->ParamsFor.IoCtl.pInputBuffer;

#ifdef DEBUG_PRINT_DOWNCALL_HEXBUF
    print_hexbuf("delaykxid buffer", inbuf, inbuf_len);
#endif /* DEBUG_PRINT_DOWNCALL_HEXBUF */

    KXID delaykxid;
    LONGLONG moredelay;

    /* Unmarshal XID+delay value */
    UPDOWNCALL_MEMCPY(&delaykxid, inbuf, sizeof(delaykxid));
    inbuf += sizeof(delaykxid);
    UPDOWNCALL_MEMCPY(&moredelay, inbuf, sizeof(moredelay));
    inbuf += sizeof(moredelay);

    /*
     * Verify that we really read all bytes send by the userland daemon!
     */
    ULONG bytesread_from_inbuf = (ULONG)(inbuf - inbuf_orig);
    if (bytesread_from_inbuf != inbuf_len) {
        print_error("nfs41_delaykxid: ASSERT (kxid=%lld): "
            "(inbuf(=0x%p)-inbuf_orig(=0x%p))(=%ld) != inbuf_len(=%ld)\n",
            (long long)delaykxid,
            inbuf,
            inbuf_orig,
            (long)bytesread_from_inbuf,
            (long)inbuf_len);
        status = STATUS_BUFFER_OVERFLOW;
    }

    ExAcquireFastMutexUnsafe(&DevExt->downcalllist.lock);
    pEntry = &DevExt->downcalllist.head;
    pEntry = pEntry->Flink;
    while (pEntry != NULL) {
        cur = (nfs41_updowncall_entry *)CONTAINING_RECORD(pEntry,
                nfs41_updowncall_entry, next);
        if (cur->kxid == delaykxid) {
            found = true;
            break;
        }
        if (pEntry->Flink == &DevExt->downcalllist.head)
            break;
        pEntry = pEntry->Flink;
    }

    if (found) {
        ExAcquireFastMutexUnsafe(&cur->lock);
    }

    ExReleaseFastMutexUnsafe(&DevExt->downcalllist.lock);

    if (!found) {
        print_error("nfs41_delaykxid: Did not find kxid=%lld entry\n",
            (long long)delaykxid);
        status = STATUS_NOT_FOUND;
        goto out;
    }

    DbgP("nfs41_delaykxid: Adding moredelay=%lld kxid=%lld entry\n",
        (long long)moredelay, (long long)delaykxid);

    (void)InterlockedAdd(&cur->timeout_secs, (LONG)moredelay);
    ExReleaseFastMutexUnsafe(&cur->lock);

out:
    FsRtlExitFileSystem();

    return status;
}
