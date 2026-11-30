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
#include <ntddstor.h>
#include <Ntstrsafe.h>

#include "nfs41sys_buildconfig.h"

#include "nfs41_driver.h"
#include "nfs41sys_debug.h"
#include "nfs41_build_features.h"

#include "nfs41sys_driver.h"
#include "nfs41sys_util.h"

static
NTSTATUS check_nfs41_queryallocatedranges_args(
    PRX_CONTEXT RxContext)
{
    NTSTATUS status = STATUS_SUCCESS;
    XXCTL_LOWIO_COMPONENT *FsCtl =
        &RxContext->LowIoContext.ParamsFor.FsCtl;
    const USHORT HeaderLen = sizeof(FILE_ALLOCATED_RANGE_BUFFER);
    __notnull const PFILE_ALLOCATED_RANGE_BUFFER in_range_buffer =
        (const PFILE_ALLOCATED_RANGE_BUFFER)FsCtl->pInputBuffer;

    if (FsCtl->pInputBuffer == NULL) {
        DbgP("check_nfs41_queryallocatedranges_args: "
            "FsCtl->pInputBuffer == NULL\n");
        status = STATUS_INVALID_USER_BUFFER;
        goto out;
    }

    if (FsCtl->InputBufferLength <
        sizeof(FILE_ALLOCATED_RANGE_BUFFER)) {
        DbgP("check_nfs41_queryallocatedranges_args: "
            "in_range_buffer to small\n");
        status = STATUS_BUFFER_TOO_SMALL;
        goto out;
    }

    if ((in_range_buffer->FileOffset.QuadPart < 0LL) ||
        (in_range_buffer->Length.QuadPart < 0LL) ||
        (in_range_buffer->Length.QuadPart >
            (MAXLONGLONG - in_range_buffer->FileOffset.QuadPart))) {
        DbgP("check_nfs41_queryallocatedranges_args: "
            "in_range_buffer invalid data\n");
        status = STATUS_INVALID_PARAMETER;
        goto out;
    }

    if (FsCtl->pOutputBuffer == NULL) {
        DbgP("check_nfs41_queryallocatedranges_args: "
            "FsCtl->pOutputBuffer == NULL\n");
        status = STATUS_INVALID_USER_BUFFER;
        goto out;
    }

    if (FsCtl->OutputBufferLength < HeaderLen) {
        RxContext->InformationToReturn = HeaderLen;
        status = STATUS_BUFFER_TOO_SMALL;
        goto out;
    }

out:
    return status;
}

static
NTSTATUS nfs41_QueryAllocatedRanges(
    IN OUT PRX_CONTEXT RxContext)
{
    PNFS41_DEVICE_EXTENSION restrict DevExt =
        NFS41GetDeviceExtensionFromRxContext(RxContext);
    NTSTATUS status = STATUS_INVALID_DEVICE_REQUEST;
    nfs41_updowncall_entry *entry = NULL;
    __notnull PMRX_SRV_OPEN SrvOpen = RxContext->pRelevantSrvOpen;
    __notnull PNFS41_SRV_OPEN nfs41_srvopen = NFS41GetSrvOpenExtension(SrvOpen);
    __notnull PNFS41_V_NET_ROOT_EXTENSION pVNetRootContext =
        NFS41GetVNetRootExtension(SrvOpen->pVNetRoot);
    __notnull PNFS41_NETROOT_EXTENSION pNetRootContext =
        NFS41GetNetRootExtension(SrvOpen->pVNetRoot->pNetRoot);
    __notnull XXCTL_LOWIO_COMPONENT *FsCtl =
        &RxContext->LowIoContext.ParamsFor.FsCtl;
    __notnull const PFILE_ALLOCATED_RANGE_BUFFER in_range_buffer =
        (const PFILE_ALLOCATED_RANGE_BUFFER)FsCtl->pInputBuffer;
    __notnull PFILE_ALLOCATED_RANGE_BUFFER out_range_buffer =
        (PFILE_ALLOCATED_RANGE_BUFFER)FsCtl->pOutputBuffer;
    ULONG out_range_buffer_len = FsCtl->OutputBufferLength;

    DbgEn();

    RxContext->IoStatusBlock.Information = 0;

    status = check_nfs41_queryallocatedranges_args(RxContext);
    if (status) {
        DbgP("nfs41_QueryAllocatedRanges: "
            "check_nfs41_queryallocatedranges_args() failed with status=0x%lx\n",
            (long)status);
        goto out;
    }

    DbgP("nfs41_QueryAllocatedRanges: "
        "in_range_buffer=(FileOffset=%lld,Length=%lld)\n",
        (long long)in_range_buffer->FileOffset.QuadPart,
        (long long)in_range_buffer->Length.QuadPart);

    /*
     * NFSv4.2 SEEK runs on the server. Flush dirty cached writes and wait
     * for the lazy writer so that |SEEK_DATA|/|SEEK_HOLE| observes the
     * current file contents. No purge is needed because this operation
     * does not modify the file.
     */
    status = RxFlushFcbInSystemCache((PFCB)RxContext->pFcb, TRUE);
    if (!NT_SUCCESS(status)) {
        DbgP("nfs41_QueryAllocatedRanges: "
            "RxFlushFcbInSystemCache() failed, status=0x%lx\n",
            (long)status);
        goto out;
    }

    status = nfs41_UpcallCreate(DevExt,
        NFS41_SYSOP_FSCTL_QUERYALLOCATEDRANGES,
        &nfs41_srvopen->sec_ctx,
        pVNetRootContext->session,
        nfs41_srvopen->nfs41_open_state,
        pNetRootContext->nfs41d_version,
        SrvOpen->pAlreadyPrefixedName,
        &entry);

    if (status)
        goto out;

    entry->u.QueryAllocatedRanges.inrange = *in_range_buffer;
    entry->u.QueryAllocatedRanges.BufferSize = out_range_buffer_len;

    /* lock the buffer for write access in user space */
    entry->u.QueryAllocatedRanges.BufferMdl = IoAllocateMdl(
        out_range_buffer,
        out_range_buffer_len,
        FALSE, FALSE, NULL);
    if (entry->u.QueryAllocatedRanges.BufferMdl == NULL) {
        status = STATUS_INTERNAL_ERROR;
        DbgP("nfs41_QueryAllocatedRanges: IoAllocateMdl() failed\n");
        goto out;
    }

#pragma warning( push )
/*
 * C28145: "The opaque MDL structure should not be modified by a
 * driver.", |MDL_MAPPING_CAN_FAIL| is the exception
 */
#pragma warning (disable : 28145)
    entry->u.QueryAllocatedRanges.BufferMdl->MdlFlags |=
        MDL_MAPPING_CAN_FAIL;
#pragma warning( pop )
    status = nfs41_ProbeAndLockKernelPages(
        entry->u.QueryAllocatedRanges.BufferMdl,
        IoModifyAccess);
    if (status) {
        DbgP("nfs41_QueryAllocatedRanges: "
            "nfs41_ProbeAndLockKernelPages() failed, status=0x%lx\n",
            (long)status);
        goto out;
    }

    status = nfs41_UpcallWaitForReply(DevExt, entry, pVNetRootContext->timeout);
    if (status) {
        /* Timeout - |nfs41_downcall()| will free |entry|+contents */
        entry = NULL;
        goto out;
    }

    if (entry->status == NO_ERROR) {
        DbgP("nfs41_QueryAllocatedRanges: SUCCESS\n");

        if (entry->u.QueryAllocatedRanges.buffer_overflow) {
            DbgP("nfs41_QueryAllocatedRanges: buffer_overflow: "
                "need at least a buffer with %ld bytes\n",
                (long)entry->u.QueryAllocatedRanges.returned_size);
            status = RxContext->CurrentIrp->IoStatus.Status =
                STATUS_BUFFER_OVERFLOW;
            RxContext->IoStatusBlock.Information =
                (ULONG_PTR)entry->u.QueryAllocatedRanges.returned_size;
        }
        else {
            status = RxContext->CurrentIrp->IoStatus.Status =
                STATUS_SUCCESS;
            RxContext->IoStatusBlock.Information =
                (ULONG_PTR)entry->u.QueryAllocatedRanges.returned_size;
        }
    }
    else {
        DbgP("nfs41_QueryAllocatedRanges: "
            "FAILURE, entry->status=0x%lx\n", entry->status);

        status = map_setfile_error(entry->status);

        RxContext->CurrentIrp->IoStatus.Status = status;
        RxContext->IoStatusBlock.Information = 0;
    }

out:
    if (entry) {
        if (entry->u.QueryAllocatedRanges.BufferMdl) {
            (void)nfs41_UnlockKernelPages(
                entry->u.QueryAllocatedRanges.BufferMdl);
            IoFreeMdl(entry->u.QueryAllocatedRanges.BufferMdl);
            entry->u.QueryAllocatedRanges.BufferMdl = NULL;
        }

        nfs41_UpcallDestroy(entry);
    }

    DbgEx();
    return status;
}

NTSTATUS marshal_nfs41_queryallocatedranges(
    nfs41_updowncall_entry *entry,
    unsigned char *buf,
    ULONG buf_len,
    ULONG *len)
{
    NTSTATUS status = STATUS_SUCCESS;
    ULONG header_len = 0;
    unsigned char *tmp = buf;

    status = marshal_nfs41_header(entry, tmp, buf_len, len);
    if (status)
        goto out;
    tmp += *len;

    header_len = *len + sizeof(FILE_ALLOCATED_RANGE_BUFFER) +
        sizeof(ULONG) +
        sizeof(HANDLE);
    if (header_len > buf_len) {
        DbgP("marshal_nfs41_queryallocatedranges: "
            "upcall buffer too small: header_len(=%ld) > buf_len(=%ld)\n",
            (long)header_len, (long)buf_len);
        status = STATUS_INSUFFICIENT_RESOURCES;
        goto out;
    }

    UPDOWNCALL_MEMCPY(tmp, &entry->u.QueryAllocatedRanges.inrange,
        sizeof(entry->u.QueryAllocatedRanges.inrange));
    tmp += sizeof(entry->u.QueryAllocatedRanges.inrange);
    UPDOWNCALL_MEMCPY(tmp, &entry->u.QueryAllocatedRanges.BufferSize,
        sizeof(entry->u.QueryAllocatedRanges.BufferSize));
    tmp += sizeof(entry->u.QueryAllocatedRanges.BufferSize);

    if (entry->u.QueryAllocatedRanges.BufferMdl) {
        status = nfs41_MapLockedPagesInNfsDaemonAddressSpace(
            &entry->u.QueryAllocatedRanges.Buffer,
            entry->u.QueryAllocatedRanges.BufferMdl,
            MmCached,
            NormalPagePriority|MdlMappingNoExecute);
        if (status != STATUS_SUCCESS) {
            print_error("marshal_nfs41_queryallocatedranges: "
                "nfs41_MapLockedPagesInNfsDaemonAddressSpace() failed, "
                "status=0x%lx\n",
                (long)status);
            goto out;
        }
    }
    UPDOWNCALL_MEMCPY(tmp, &entry->u.QueryAllocatedRanges.Buffer,
        sizeof(entry->u.QueryAllocatedRanges.Buffer));
    tmp += sizeof(sizeof(entry->u.QueryAllocatedRanges.Buffer));

    *len = (ULONG)(tmp - buf);
    if (*len != header_len) {
        DbgP("marshal_nfs41_queryallocatedranges: "
            "*len(=%ld) != header_len(=%ld)\n",
            (long)*len, (long)header_len);
        status = STATUS_INSUFFICIENT_RESOURCES;
        goto out;
    }

    DbgP("marshal_nfs41_queryallocatedranges: name='%wZ' "
        "buffersize=0x%lx, buffer=0x%p\n",
         entry->filename,
         (long)entry->u.QueryAllocatedRanges.BufferSize,
         (void *)entry->u.QueryAllocatedRanges.Buffer);
out:
    return status;
}

NTSTATUS unmarshal_nfs41_queryallocatedranges(
    nfs41_updowncall_entry *cur,
    const unsigned char *restrict *restrict buf)
{
    NTSTATUS status = STATUS_SUCCESS;

    if (cur->u.QueryAllocatedRanges.Buffer) {
        (void)nfs41_UnmapLockedKernelPagesInNfsDaemonAddressSpace(
            cur->u.QueryAllocatedRanges.Buffer,
            cur->u.QueryAllocatedRanges.BufferMdl);
        cur->u.QueryAllocatedRanges.Buffer = NULL;
    }

    UPDOWNCALL_MEMCPY(&cur->u.QueryAllocatedRanges.buffer_overflow,
        *buf, sizeof(BOOLEAN));
    *buf += sizeof(BOOLEAN);
    UPDOWNCALL_MEMCPY(&cur->u.QueryAllocatedRanges.returned_size,
        *buf, sizeof(ULONG));
    *buf += sizeof(ULONG);

    DbgP("unmarshal_nfs41_queryallocatedranges: "
        "buffer_overflow=%d returned_size=%lu\n",
        (int)cur->u.QueryAllocatedRanges.buffer_overflow,
        cur->u.QueryAllocatedRanges.returned_size);

    return status;
}

#ifndef NFS41_DRIVER_INTERCEPT_SET_SPARSE
static
NTSTATUS nfs41_SetSparse(
    IN OUT PRX_CONTEXT RxContext)
{
    NTSTATUS status = STATUS_INVALID_DEVICE_REQUEST;
    __notnull PMRX_SRV_OPEN SrvOpen = RxContext->pRelevantSrvOpen;
    __notnull XXCTL_LOWIO_COMPONENT *FsCtl =
        &RxContext->LowIoContext.ParamsFor.FsCtl;
    __notnull const PFILE_SET_SPARSE_BUFFER set_parse_buffer =
        (const PFILE_SET_SPARSE_BUFFER)FsCtl->pInputBuffer;

    DbgEn();

    /*
     * We do not do any access checks here because ms-nfs41-client
     * files always have the |FILE_ATTRIBUTE_SPARSE_FILE| set.
     * This function is basically only a dummy which returns
     * |STATUS_SUCCESS| (if the correct are provided) to conform
     * sto the Win32 sparse file API.
     */

    /*
     * Special case: No input buffer, so we treat this as if we got
     * |set_parse_buffer->SetSparse == TRUE|
     */
    if (FsCtl->InputBufferLength == 0) {
        /*
         * We treat all files on NFS as sparse files by default,
         * so setting the flag is just a (valid) NOP
         */
        DbgP("nfs41_SetSparse: "
            "SUCCESS: FsCtl->InputBufferLength==0, "
            "treating as SetSparse=TRUE for file '%wZ'\n",
            SrvOpen->pAlreadyPrefixedName);
        status = STATUS_SUCCESS;
        goto out;
    }

    if (FsCtl->InputBufferLength < sizeof(FILE_SET_SPARSE_BUFFER)) {
        DbgP("nfs41_SetSparse: Buffer too small\n");
        status = STATUS_INVALID_PARAMETER;
        goto out;
    }

    if (set_parse_buffer->SetSparse) {
        /*
         * We treat all files on NFS as sparse files by default,
         * so setting the flag is just a (valid) NOP
         */
        DbgP("nfs41_SetSparse: "
            "SUCCESS: SetSparse=TRUE for file '%wZ'\n",
            SrvOpen->pAlreadyPrefixedName);
        status = STATUS_SUCCESS;
    }
    else {
        /*
         * We cannot disable the sparse flag, as we treat all files
         * on NFS as sparse files
         */
        DbgP("nfs41_SetSparse: "
            "FAIL: Cannot set SetSparse=FALSE for file '%wZ'\n",
            SrvOpen->pAlreadyPrefixedName);
        status = STATUS_INVALID_PARAMETER;
    }

out:
    DbgEx();
    return status;
}
#endif /* !NFS41_DRIVER_INTERCEPT_SET_SPARSE */

static
NTSTATUS check_nfs41_setzerodata_args(
    PRX_CONTEXT RxContext)
{
    NTSTATUS status = STATUS_SUCCESS;
    __notnull PMRX_SRV_OPEN SrvOpen = RxContext->pRelevantSrvOpen;
    __notnull PNFS41_V_NET_ROOT_EXTENSION VNetRootContext =
        NFS41GetVNetRootExtension(SrvOpen->pVNetRoot);

    /* access checks */
    if (VNetRootContext->read_only) {
        status = STATUS_MEDIA_WRITE_PROTECTED;
        goto out;
    }
    if (!(SrvOpen->DesiredAccess &
        (FILE_WRITE_DATA|FILE_WRITE_ATTRIBUTES))) {
        status = STATUS_ACCESS_DENIED;
        goto out;
    }
out:
    return status;
}

static
NTSTATUS nfs41_SetZeroData(
    IN OUT PRX_CONTEXT RxContext)
{
    PNFS41_DEVICE_EXTENSION restrict DevExt =
        NFS41GetDeviceExtensionFromRxContext(RxContext);
    NTSTATUS status = STATUS_INVALID_DEVICE_REQUEST;
    nfs41_updowncall_entry *entry = NULL;
    __notnull PMRX_SRV_OPEN SrvOpen = RxContext->pRelevantSrvOpen;
    __notnull PNFS41_SRV_OPEN nfs41_srvopen = NFS41GetSrvOpenExtension(SrvOpen);
    __notnull PNFS41_V_NET_ROOT_EXTENSION pVNetRootContext =
        NFS41GetVNetRootExtension(SrvOpen->pVNetRoot);
    __notnull PNFS41_NETROOT_EXTENSION pNetRootContext =
        NFS41GetNetRootExtension(SrvOpen->pVNetRoot->pNetRoot);
    __notnull XXCTL_LOWIO_COMPONENT *FsCtl =
        &RxContext->LowIoContext.ParamsFor.FsCtl;
    __notnull const PFILE_ZERO_DATA_INFORMATION setzerodatabuffer =
        (const PFILE_ZERO_DATA_INFORMATION)FsCtl->pInputBuffer;
    bool fcb_locked_exclusive = false;

    DbgEn();

    RxContext->IoStatusBlock.Information = 0;

    status = check_nfs41_setzerodata_args(RxContext);
    if (status)
        goto out;

    if (FsCtl->pInputBuffer == NULL) {
        DbgP("nfs41_SetZeroData: FsCtl->pInputBuffer == NULL\n");
        status = STATUS_INVALID_USER_BUFFER;
        goto out;
    }

    if (FsCtl->InputBufferLength <
        sizeof(FILE_ZERO_DATA_INFORMATION)) {
        DbgP("nfs41_SetZeroData: "
            "buffer to small\n");
        status = STATUS_BUFFER_TOO_SMALL;
        goto out;
    }

    status = RxAcquireExclusiveFcbResourceInMRx(RxContext->pFcb);
    if (!NT_SUCCESS(status)) {
        DbgP("nfs41_SetZeroData: "
            "RxAcquireExclusiveFcbResourceInMRx() failed, status=0x%lx\n",
            status);
        goto out;
    }
    fcb_locked_exclusive = true;

    DbgP("nfs41_SetZeroData: "
        "setzerodatabuffer=(FileOffset=%lld,BeyondFinalZero=%lld)\n",
        (long long)setzerodatabuffer->FileOffset.QuadPart,
        (long long)setzerodatabuffer->BeyondFinalZero.QuadPart);

    /*
     * NFSv4.2 DEALLOCATE is basically a "write" operation, but happens
     * only on the NFS server side. We need to flush our NFS client
     * cache, wait for the kernel lazy writer and purge the cache map
     * before doing the DEALLOCATE, to avoid that we have outstanding
     * writes in the kernel cache at the same location where the
     * DEALLOCATE should do it's work.
     */
    status = RxPurgeFcbInSystemCache((PFCB)RxContext->pFcb,
        NULL, 0L, TRUE, TRUE);
    if (!NT_SUCCESS(status)) {
        DbgP("nfs41_SetZeroData: "
            "RxPurgeFcbInSystemCache() failed, status=0x%lx\n",
            (long)status);
        goto out;
    }

    status = nfs41_UpcallCreate(DevExt,
        NFS41_SYSOP_FSCTL_SET_ZERO_DATA,
        &nfs41_srvopen->sec_ctx,
        pVNetRootContext->session,
        nfs41_srvopen->nfs41_open_state,
        pNetRootContext->nfs41d_version,
        SrvOpen->pAlreadyPrefixedName,
        &entry);

    if (status)
        goto out;

    entry->u.SetZeroData.setzerodata = *setzerodatabuffer;

    status = nfs41_UpcallWaitForReply(DevExt, entry, pVNetRootContext->timeout);
    if (status) {
        /* Timeout - |nfs41_downcall()| will free |entry|+contents */
        entry = NULL;
        goto out;
    }

    if (!entry->status) {
        DbgP("nfs41_SetZeroData: SUCCESS\n");
        RxContext->CurrentIrp->IoStatus.Status = STATUS_SUCCESS;
        RxContext->IoStatusBlock.Information = 0;
    }
    else {
        DbgP("nfs41_SetZeroData: "
            "FAILURE, entry->status=0x%lx\n", entry->status);
        status = map_setfile_error(entry->status);
        RxContext->CurrentIrp->IoStatus.Status = status;
        RxContext->IoStatusBlock.Information = 0;
    }

out:
    if (fcb_locked_exclusive) {
        RxReleaseFcbResourceInMRx(RxContext->pFcb);
    }

    if (entry) {
        nfs41_UpcallDestroy(entry);
    }

    DbgEx();
    return status;
}

NTSTATUS marshal_nfs41_setzerodata(
    nfs41_updowncall_entry *entry,
    unsigned char *buf,
    ULONG buf_len,
    ULONG *len)
{
    NTSTATUS status = STATUS_SUCCESS;
    ULONG header_len = 0;
    unsigned char *tmp = buf;

    status = marshal_nfs41_header(entry, tmp, buf_len, len);
    if (status)
        goto out;
    tmp += *len;

    header_len = *len + sizeof(FILE_ZERO_DATA_INFORMATION);
    if (header_len > buf_len) {
        DbgP("marshal_nfs41_setzerodata: "
            "upcall buffer too small: header_len(=%ld) > buf_len(=%ld)\n",
            (long)header_len, (long)buf_len);
        status = STATUS_INSUFFICIENT_RESOURCES;
        goto out;
    }

    UPDOWNCALL_MEMCPY(tmp, &entry->u.SetZeroData.setzerodata,
        sizeof(entry->u.SetZeroData.setzerodata));
    tmp += sizeof(entry->u.SetZeroData.setzerodata);

    *len = (ULONG)(tmp - buf);
    if (*len != header_len) {
        DbgP("marshal_nfs41_setzerodata: *len(=%ld) != header_len(=%ld)\n",
            (long)*len, (long)header_len);
        status = STATUS_INSUFFICIENT_RESOURCES;
        goto out;
    }

    DbgP("marshal_nfs41_setzerodata: name='%wZ'\n",
         entry->filename);
out:
    return status;
}

NTSTATUS unmarshal_nfs41_setzerodata(
    nfs41_updowncall_entry *cur,
    const unsigned char *restrict *restrict buf)
{
    NTSTATUS status = STATUS_SUCCESS;

    UPDOWNCALL_MEMCPY(&cur->changeattr, *buf, sizeof(cur->changeattr));
    *buf += sizeof(cur->changeattr);
    DbgP("unmarshal_nfs41_setzerodata: returned changeattr=%llu\n",
        cur->changeattr);

    return status;
}

static
NTSTATUS check_nfs41_duplicatedata_args(
    PRX_CONTEXT RxContext)
{
    NTSTATUS status = STATUS_SUCCESS;
    __notnull PMRX_SRV_OPEN SrvOpen = RxContext->pRelevantSrvOpen;
    __notnull PNFS41_V_NET_ROOT_EXTENSION VNetRootContext =
        NFS41GetVNetRootExtension(SrvOpen->pVNetRoot);
    __notnull PNFS41_FCB nfs41_fcb = NFS41GetFcbExtension(RxContext->pFcb);

    /* access checks */
    if (VNetRootContext->read_only) {
        status = STATUS_MEDIA_WRITE_PROTECTED;
        goto out;
    }
    if (!(SrvOpen->DesiredAccess &
        (FILE_WRITE_DATA|FILE_WRITE_ATTRIBUTES))) {
        status = STATUS_ACCESS_DENIED;
        goto out;
    }

    if (nfs41_fcb->StandardInfo.Directory) {
        status = STATUS_FILE_IS_A_DIRECTORY;
        goto out;
    }
out:
    return status;
}

static
NTSTATUS nfs41_DuplicateData(
    IN OUT PRX_CONTEXT RxContext)
{
    PNFS41_DEVICE_EXTENSION restrict DevExt =
        NFS41GetDeviceExtensionFromRxContext(RxContext);
    NTSTATUS status = STATUS_INVALID_DEVICE_REQUEST;
    nfs41_updowncall_entry *entry = NULL;
    __notnull PMRX_SRV_OPEN SrvOpen = RxContext->pRelevantSrvOpen;
    __notnull PNFS41_SRV_OPEN nfs41_srvopen = NFS41GetSrvOpenExtension(SrvOpen);
    __notnull PNFS41_V_NET_ROOT_EXTENSION pVNetRootContext =
        NFS41GetVNetRootExtension(SrvOpen->pVNetRoot);
    __notnull PNFS41_NETROOT_EXTENSION pNetRootContext =
        NFS41GetNetRootExtension(SrvOpen->pVNetRoot->pNetRoot);
    __notnull XXCTL_LOWIO_COMPONENT *FsCtl =
        &RxContext->LowIoContext.ParamsFor.FsCtl;
    PFCB srcfcb = NULL;
    PFOBX srcfox = NULL;
    bool src_fcb_locked_exclusive = false;
    bool dest_fcb_locked_exclusive = false;

    /*
     * Temporary store |FSCTL_DUPLICATE_EXTENTS_TO_FILE| data here, which
     * can be either |DUPLICATE_EXTENTS_DATA32| for 32bit processes on a
     * 64bit kernel, |DUPLICATE_EXTENTS_DATA| for 64bit processes on a
     * 64bit kernel, or |DUPLICATE_EXTENTS_DATA| for 32bit processes on
     * a 32bit kernel
     */
    struct {
        HANDLE      handle;
        LONGLONG    srcfileoffset;
        LONGLONG    destfileoffset;
        LONGLONG    bytecount;
    } dd;

    DbgEn();

    PFILE_OBJECT srcfo = NULL;
    LONGLONG io_delay;

    RxContext->IoStatusBlock.Information = 0;

    status = check_nfs41_duplicatedata_args(RxContext);
    if (status)
        goto out;

    if (FsCtl->pInputBuffer == NULL) {
        DbgP("nfs41_DuplicateData: "
            "FsCtl->pInputBuffer == NULL\n");
        status = STATUS_INVALID_USER_BUFFER;
        goto out;
    }

#if defined(_WIN64)
    if (IoIs32bitProcess(RxContext->CurrentIrp)) {
        if (FsCtl->InputBufferLength <
            sizeof(DUPLICATE_EXTENTS_DATA32)) {
            DbgP("nfs41_DuplicateData: "
                "buffer too small for DUPLICATE_EXTENTS_DATA32\n");
            status = STATUS_BUFFER_TOO_SMALL;
            goto out;
        }

        const PDUPLICATE_EXTENTS_DATA32 ded32bit =
            (const PDUPLICATE_EXTENTS_DATA32)FsCtl->pInputBuffer;

        dd.handle           = (HANDLE)ded32bit->FileHandle;
        dd.srcfileoffset    = ded32bit->SourceFileOffset.QuadPart;
        dd.destfileoffset   = ded32bit->TargetFileOffset.QuadPart;
        dd.bytecount        = ded32bit->ByteCount.QuadPart;
    }
    else
#endif /* defined(_WIN64) */
    {
        if (FsCtl->InputBufferLength <
            sizeof(DUPLICATE_EXTENTS_DATA)) {
            DbgP("nfs41_DuplicateData: "
                "buffer too small for DUPLICATE_EXTENTS_DATA\n");
            status = STATUS_BUFFER_TOO_SMALL;
            goto out;
        }

        const PDUPLICATE_EXTENTS_DATA ded =
            (const PDUPLICATE_EXTENTS_DATA)FsCtl->pInputBuffer;

        dd.handle           = ded->FileHandle;
        dd.srcfileoffset    = ded->SourceFileOffset.QuadPart;
        dd.destfileoffset   = ded->TargetFileOffset.QuadPart;
        dd.bytecount        = ded->ByteCount.QuadPart;
    }

    DbgP("nfs41_DuplicateData: "
        "dd=(handle=0x%p,"
        "srcfileoffset=%lld,"
        "destfileoffset=%lld,"
        "bytecount=%lld)\n",
        (void *)dd.handle,
        (long long)dd.srcfileoffset,
        (long long)dd.destfileoffset,
        (long long)dd.bytecount);

    if (dd.bytecount == 0LL) {
        status = STATUS_SUCCESS;
        goto out;
    }

    status = ObReferenceObjectByHandle(dd.handle,
        0,
        *IoFileObjectType,
        RxContext->CurrentIrp->RequestorMode,
        (void **)&srcfo,
        NULL);
    if (!NT_SUCCESS(status)) {
        DbgP("nfs41_DuplicateData: "
            "ObReferenceObjectByHandle returned 0x%lx\n",
            status);
        goto out;
    }

    DbgP("nfs41_DuplicateData: "
        "srcfo=0x%p srcfo->FileName='%wZ'\n",
        srcfo,
        &srcfo->FileName);

    if (srcfo->DeviceObject !=
        RxContext->CurrentIrpSp->FileObject->DeviceObject) {
        DbgP("nfs41_DuplicateData: "
            "source and destination are on different volumes\n");
        status = STATUS_INVALID_PARAMETER;
        goto out;
    }

    srcfcb = srcfo->FsContext;
    srcfox = srcfo->FsContext2;
    PNFS41_FCB nfs41_src_fcb = NFS41GetFcbExtension(srcfcb);
    PNFS41_SRV_OPEN src_nfs41_srvopen = NFS41GetSrvOpenExtension(srcfox->SrvOpen);

    if (!nfs41_src_fcb) {
        DbgP("nfs41_DuplicateData: No nfs41_src_fcb\n");
        status = STATUS_INVALID_PARAMETER;
        goto out;
    }

    if (nfs41_src_fcb->StandardInfo.Directory) {
        DbgP("nfs41_DuplicateData: src is a dir\n");
        status = STATUS_FILE_IS_A_DIRECTORY;
        goto out;
    }

    /*
     * Note that |srcfcb == RxContext->pFcb| works because
     * |RxAcquireExclusiveFcbResourceInMRx()| allows recursive locking
     */
    status = RxAcquireExclusiveFcbResourceInMRx((PMRX_FCB)srcfcb);
    if (!NT_SUCCESS(status)) {
        DbgP("nfs41_DuplicateData: "
            "RxAcquireExclusiveFcbResourceInMRx() failed, status=0x%lx\n",
            status);
        goto out;
    }
    src_fcb_locked_exclusive = true;

    status = RxAcquireExclusiveFcbResourceInMRx(RxContext->pFcb);
    if (!NT_SUCCESS(status)) {
        DbgP("nfs41_DuplicateData: "
            "RxAcquireExclusiveFcbResourceInMRx() failed, status=0x%lx\n",
            status);
        goto out;
    }
    dest_fcb_locked_exclusive = true;

    /*
     * NFSv4.2 CLONE is basically a "write" operation, but happens
     * only on the NFS server side. We need to flush our NFS client
     * cache for the src file, flush+purge the dest file, and wait
     * in both cases for the kernel lazy writer before doing the CLONE,
     * to avoid that we have outstanding writes in the kernel cache at
     * the same location where the CLONE should do it's work.
     */
    DbgP("nfs41_DuplicateData: flushing src file '%wZ'\n",
        srcfox->SrvOpen->pAlreadyPrefixedName);
    (void)RxFlushFcbInSystemCache((PFCB)srcfcb, TRUE);

    DbgP("nfs41_DuplicateData: flush+purge dest file '%wZ'\n",
        RxContext->pRelevantSrvOpen->pAlreadyPrefixedName);
    (void)RxPurgeFcbInSystemCache((PFCB)RxContext->pFcb, NULL, 0L, TRUE, TRUE);

    status = nfs41_UpcallCreate(DevExt,
        NFS41_SYSOP_FSCTL_DUPLICATE_DATA,
        &nfs41_srvopen->sec_ctx,
        pVNetRootContext->session,
        nfs41_srvopen->nfs41_open_state,
        pNetRootContext->nfs41d_version,
        SrvOpen->pAlreadyPrefixedName,
        &entry);

    if (status)
        goto out;

    entry->u.DuplicateData.src_state = src_nfs41_srvopen->nfs41_open_state;
    entry->u.DuplicateData.srcfileoffset = dd.srcfileoffset;
    entry->u.DuplicateData.destfileoffset = dd.destfileoffset;
    entry->u.DuplicateData.bytecount = dd.bytecount;

    /* Add extra timeout depending on file size */
    io_delay = pVNetRootContext->timeout +
        EXTRA_TIMEOUT_PER_BYTE(entry->u.DuplicateData.bytecount);

    status = nfs41_UpcallWaitForReply(DevExt, entry, io_delay);
    if (status) {
        /* Timeout - |nfs41_downcall()| will free |entry|+contents */
        entry = NULL;
        goto out;
    }

    if (entry->status == 0) {
        PFCB pFcb = (PFCB)RxContext->pFcb;
        PNFS41_FCB nfs41_fcb = NFS41GetFcbExtension(RxContext->pFcb);
        LONGLONG file_size;
        ULONGLONG allocation_size;
        UINT32 mode;
        ULONGLONG modify_time;

        file_size = entry->u.DuplicateData.file_size;
        allocation_size = entry->u.DuplicateData.space_used;
        mode = entry->u.DuplicateData.mode;
        modify_time = entry->u.DuplicateData.modify_time;

        DbgP("nfs41_DuplicateData: SUCCESS: "
            "changeattr=%llu,"
            "filesize=%lld,"
            "allocationsize=%llu,"
            "mode=0%lo,"
            "modify_time=%llu\n",
            (unsigned long long)entry->changeattr,
            (long long)file_size,
            (unsigned long long)allocation_size,
            (long)mode,
            (unsigned long long)modify_time);

        /* Update our |BasicInfo|+|StandardInfo| ... */
        nfs41_fcb->changeattr = entry->changeattr;
        nfs41_fcb->mode = mode;
        nfs41_fcb->BasicInfo.LastWriteTime.QuadPart = modify_time;
        nfs41_fcb->BasicInfo.ChangeTime.QuadPart = modify_time;
        nfs41_fcb->StandardInfo.EndOfFile.QuadPart = file_size;
        nfs41_fcb->StandardInfo.AllocationSize.QuadPart = allocation_size;

        /* Update FCB information ... */
        RxSetFileSizeWithLock(pFcb, &file_size);
        pFcb->Header.AllocationSize.QuadPart = allocation_size;
        pFcb->Header.ValidDataLength.QuadPart = file_size;
        pFcb->ActualAllocationLength = allocation_size;
        pFcb->LastWriteTime.QuadPart = modify_time;
        pFcb->LastChangeTime.QuadPart = modify_time;

        RxContext->CurrentIrp->IoStatus.Status = STATUS_SUCCESS;
        RxContext->IoStatusBlock.Information = 0;
    }
    else {
        DbgP("nfs41_DuplicateData: "
            "FAILURE, entry->status=0x%lx\n", entry->status);
        status = map_setfile_error(entry->status);
        RxContext->CurrentIrp->IoStatus.Status = status;
        RxContext->IoStatusBlock.Information = 0;
    }

out:
    if (src_fcb_locked_exclusive) {
        RxReleaseFcbResourceInMRx((PMRX_FCB)srcfcb);
    }

    if (dest_fcb_locked_exclusive) {
        RxReleaseFcbResourceInMRx(RxContext->pFcb);
    }

    if (entry) {
        nfs41_UpcallDestroy(entry);
    }

    if (srcfo) {
        ObDereferenceObject(srcfo);
    }

    DbgEx();
    return status;
}

NTSTATUS marshal_nfs41_duplicatedata(
    nfs41_updowncall_entry *entry,
    unsigned char *buf,
    ULONG buf_len,
    ULONG *len)
{
    NTSTATUS status = STATUS_SUCCESS;
    ULONG header_len = 0;
    unsigned char *tmp = buf;

    status = marshal_nfs41_header(entry, tmp, buf_len, len);
    if (status)
        goto out;
    tmp += *len;

    header_len = *len +
        sizeof(void *) +
        3*sizeof(LONGLONG);
    if (header_len > buf_len) {
        DbgP("marshal_nfs41_duplicatedata: "
            "upcall buffer too small: header_len(=%ld) > buf_len(=%ld)\n",
            (long)header_len, (long)buf_len);
        status = STATUS_INSUFFICIENT_RESOURCES;
        goto out;
    }

    UPDOWNCALL_MEMCPY(tmp, &entry->u.DuplicateData.src_state,
        sizeof(entry->u.DuplicateData.src_state));
    tmp += sizeof(entry->u.DuplicateData.src_state);
    UPDOWNCALL_MEMCPY(tmp, &entry->u.DuplicateData.srcfileoffset,
        sizeof(entry->u.DuplicateData.srcfileoffset));
    tmp += sizeof(entry->u.DuplicateData.srcfileoffset);
    UPDOWNCALL_MEMCPY(tmp, &entry->u.DuplicateData.destfileoffset,
        sizeof(entry->u.DuplicateData.destfileoffset));
    tmp += sizeof(entry->u.DuplicateData.destfileoffset);
    UPDOWNCALL_MEMCPY(tmp, &entry->u.DuplicateData.bytecount,
        sizeof(entry->u.DuplicateData.bytecount));
    tmp += sizeof(entry->u.DuplicateData.bytecount);

    *len = (ULONG)(tmp - buf);
    if (*len != header_len) {
        DbgP("marshal_nfs41_duplicatedata: *len(=%ld) != header_len(=%ld)\n",
            (long)*len, (long)header_len);
        status = STATUS_INSUFFICIENT_RESOURCES;
        goto out;
    }

    DbgP("marshal_nfs41_duplicatedata: name='%wZ'\n",
         entry->filename);
out:
    return status;
}

NTSTATUS unmarshal_nfs41_duplicatedata(
    nfs41_updowncall_entry *cur,
    const unsigned char *restrict *restrict buf)
{
    NTSTATUS status = STATUS_SUCCESS;

    UPDOWNCALL_MEMCPY(&cur->changeattr, *buf, sizeof(cur->changeattr));
    *buf += sizeof(cur->changeattr);
    UPDOWNCALL_MEMCPY(&cur->u.DuplicateData.file_size, *buf,
        sizeof(cur->u.DuplicateData.file_size));
    *buf += sizeof(cur->u.DuplicateData.file_size);
    UPDOWNCALL_MEMCPY(&cur->u.DuplicateData.space_used, *buf,
        sizeof(cur->u.DuplicateData.space_used));
    *buf += sizeof(cur->u.DuplicateData.space_used);
    UPDOWNCALL_MEMCPY(&cur->u.DuplicateData.mode, *buf,
        sizeof(cur->u.DuplicateData.mode));
    *buf += sizeof(cur->u.DuplicateData.mode);
    UPDOWNCALL_MEMCPY(&cur->u.DuplicateData.modify_time, *buf,
        sizeof(cur->u.DuplicateData.modify_time));
    *buf += sizeof(cur->u.DuplicateData.modify_time);

    DbgP("unmarshal_nfs41_duplicatedata: returned "
        "changeattr=%llu,"
        "filesize=%llu,"
        "allocationsize=%llu,"
        "mode=0%lo,"
        "modifytime=%llu\n",
        (unsigned long long)cur->changeattr,
        (unsigned long long)cur->u.DuplicateData.file_size,
        (unsigned long long)cur->u.DuplicateData.space_used,
        (long)cur->u.DuplicateData.mode,
        (unsigned long long)cur->u.DuplicateData.modify_time);

    return status;
}

/*
 * |offloadcontext_entry| - context to store |FSCTL_OFFLOAD_READ| token
 * information
 *
 * * Notes:
 * - These are stored in a global list, as |FSCTL_OFFLOAD_READ|+
 * |FSCTL_OFFLOAD_WRITE| is intended to work for intra-server and
 * inter-server copies, so |FSCTL_OFFLOAD_READ| might be done on one
 * filesystem but |FSCTL_OFFLOAD_WRITE| might be done on a different
 * one
 *
 * * FIXME:
 * - Is it legal if one user passes a token to another user, or
 * should this be prevented ?
 * - |offloadcontext_entry| lifetime is unkown. Right now we create
 * it via |FSCTL_OFFLOAD_READ| and remove it when the matching file gets
 * closed, but we ignore |FSCTL_OFFLOAD_READ_INPUT.TokenTimeToLive|
 */
typedef struct _offloadcontext_entry
{
    LIST_ENTRY              next;
    /*
     * r/w lock - shared access for |FSCTL_OFFLOAD_WRITE|, so one token can
     * be used for multiple parallel writes, exclusive access for file delete
     * (i.e. wait until all shared access before deleting the context)
     */
    ERESOURCE               resource;
    STORAGE_OFFLOAD_TOKEN   token;
    PMRX_FOBX               src_fobx;
    ULONGLONG               src_fileoffset;
    ULONGLONG               src_length;
} offloadcontext_entry;


void nfs41_remove_offloadcontexts_for_fobx(
    IN PNFS41_DEVICE_EXTENSION restrict DevExt,
    IN PMRX_FOBX pFobx)
{
    PLIST_ENTRY pEntry;
    offloadcontext_entry *cur, *found;

again:
    found = NULL;

    ExAcquireFastMutexUnsafe(&DevExt->offloadcontextlist.lock);

    pEntry = DevExt->offloadcontextlist.head.Flink;
    while (!IsListEmpty(&DevExt->offloadcontextlist.head)) {
        cur = (offloadcontext_entry *)CONTAINING_RECORD(pEntry,
            offloadcontext_entry, next);
        if (cur->src_fobx == pFobx) {
            found = cur;
            break;
        }
        if (pEntry->Flink == &DevExt->offloadcontextlist.head) {
            break;
        }
        pEntry = pEntry->Flink;
    }

    if (found) {
        DbgP("nfs41_remove_offloadcontexts_for_fobx(pFobx=0x%p): "
            "removing found=0x%p\n",
            pFobx,
            found);

        /*
         * Wait for any shared access in |nfs41_OffloadWrite()|
         * to finish while holding the list lock, so no new shared
         * access can be obtained before the entry is unlinked.
         */
        (void)ExAcquireResourceExclusiveLite(&found->resource, TRUE);
        RemoveEntryList(&found->next);
        ExReleaseFastMutexUnsafe(&DevExt->offloadcontextlist.lock);
        ExReleaseResourceLite(&found->resource);
        ExDeleteResourceLite(&found->resource);
        RxFreePool(found);
        goto again;
    }

    ExReleaseFastMutexUnsafe(&DevExt->offloadcontextlist.lock);
}

static
offloadcontext_entry *nfs41_find_offloadcontext_acquireshared(
    IN PNFS41_DEVICE_EXTENSION restrict DevExt,
    IN offloadcontext_entry *unvalidated_oce)
{
    PLIST_ENTRY pEntry;
    offloadcontext_entry *cur, *found = NULL;

    ExAcquireFastMutexUnsafe(&DevExt->offloadcontextlist.lock);

    pEntry = DevExt->offloadcontextlist.head.Flink;
    while (!IsListEmpty(&DevExt->offloadcontextlist.head)) {
        cur = (offloadcontext_entry *)CONTAINING_RECORD(pEntry,
            offloadcontext_entry, next);
        if (cur == unvalidated_oce) {
            found = cur;
            break;
        }
        if (pEntry->Flink == &DevExt->offloadcontextlist.head) {
            break;
        }
        pEntry = pEntry->Flink;
    }

    if (found) {
#ifdef DEBUG_FSCTL_OFFLOAD_READWRITE
        DbgP("nfs41_find_offloadcontext_acquireshared(unvalidated_oce=0x%p): "
            "found=0x%p\n",
            unvalidated_oce);
#endif /* DEBUG_FSCTL_OFFLOAD_READWRITE */

        (void)ExAcquireSharedStarveExclusive(&found->resource, TRUE);
        ExReleaseFastMutexUnsafe(&DevExt->offloadcontextlist.lock);
        return found;
    }
    else {
        DbgP("nfs41_find_offloadcontext_acquireshared(unvalidated_oce=0x%p): "
            "Nothing found.\n",
            unvalidated_oce);
        ExReleaseFastMutexUnsafe(&DevExt->offloadcontextlist.lock);
        return NULL;
    }
}

static
NTSTATUS nfs41_OffloadRead(
    IN OUT PRX_CONTEXT RxContext)
{
    PNFS41_DEVICE_EXTENSION restrict DevExt =
        NFS41GetDeviceExtensionFromRxContext(RxContext);
    NTSTATUS status = STATUS_INVALID_DEVICE_REQUEST;
    __notnull const XXCTL_LOWIO_COMPONENT *FsCtl =
        &RxContext->LowIoContext.ParamsFor.FsCtl;
    __notnull PNFS41_FCB nfs41_fcb = NFS41GetFcbExtension(RxContext->pFcb);

    DbgEn();

    RxContext->IoStatusBlock.Information = 0;

    if (FsCtl->pInputBuffer == NULL) {
        status = STATUS_INVALID_USER_BUFFER;
        goto out;
    }

    if (FsCtl->pOutputBuffer == NULL) {
        status = STATUS_INVALID_USER_BUFFER;
        goto out;
    }

    if (FsCtl->InputBufferLength < sizeof(FSCTL_OFFLOAD_READ_INPUT)) {
        DbgP("nfs41_OffloadRead: "
            "buffer too small for FSCTL_OFFLOAD_READ_INPUT\n");
        status = STATUS_BUFFER_TOO_SMALL;
        goto out;
    }
    if (FsCtl->OutputBufferLength < sizeof(FSCTL_OFFLOAD_READ_OUTPUT)) {
        DbgP("nfs41_OffloadRead: "
            "buffer too small for FSCTL_OFFLOAD_READ_OUTPUT\n");
        status = STATUS_BUFFER_TOO_SMALL;
        goto out;
    }

    if (nfs41_fcb->StandardInfo.Directory) {
        status = STATUS_FILE_IS_A_DIRECTORY;
        goto out;
    }

    const PFSCTL_OFFLOAD_READ_INPUT ori =
        (const PFSCTL_OFFLOAD_READ_INPUT)FsCtl->pInputBuffer;
    PFSCTL_OFFLOAD_READ_OUTPUT oro =
        (PFSCTL_OFFLOAD_READ_OUTPUT)FsCtl->pOutputBuffer;

    DbgP("nfs41_OffloadRead: "
        "ori->(Size=%lu, Flags=0x%lx, TokenTimeToLive=%lu, Reserved=%lu, "
        "FileOffset=%llu, CopyLength=%llu)\n",
        (unsigned long)ori->Size,
        (unsigned long)ori->Flags,
        (unsigned long)ori->TokenTimeToLive,
        (unsigned long)ori->Reserved,
        (unsigned long long)ori->FileOffset,
        (unsigned long long)ori->CopyLength);

    offloadcontext_entry *oce = RxAllocatePoolWithTag(NonPagedPoolNx,
        sizeof(offloadcontext_entry), NFS41_MM_POOLTAG);
    if (oce == NULL) {
        status = STATUS_INSUFFICIENT_RESOURCES;
        goto out;
    }

    DbgP("nfs41_OffloadRead: oce=0x%p\n", oce);

    (void)ExInitializeResourceLite(&oce->resource);

    (void)memset(&oce->token, 0, sizeof(oce->token));
    /* Add safeguard to |TokenType| */
    oce->token.TokenType[0] = 'N';
    oce->token.TokenType[1] = 'F';
    oce->token.TokenType[2] = 'S';
    oce->token.TokenType[3] = '4';
    /* FIXME: What about the endianness of |TokenIdLength| ? */
    *((USHORT *)(&oce->token.TokenIdLength[0])) =
        STORAGE_OFFLOAD_TOKEN_ID_LENGTH;
    *((void **)(&oce->token.Token[0])) = oce;
    oce->src_fobx = RxContext->pFobx;
    oce->src_fileoffset = ori->FileOffset;
    oce->src_length = ori->CopyLength;

    oro->Size = sizeof(FSCTL_OFFLOAD_READ_OUTPUT);
    oro->Flags = 0;
    oro->TransferLength = ori->CopyLength;
    (void)UPDOWNCALL_MEMCPY(&oro->Token[0], &oce->token, sizeof(oce->token));

    nfs41_AddEntry(DevExt->offloadcontextlist.lock,
        DevExt->offloadcontextlist, oce);

    RxContext->CurrentIrp->IoStatus.Status = status = STATUS_SUCCESS;
    RxContext->InformationToReturn = sizeof(FSCTL_OFFLOAD_READ_OUTPUT);

out:
    DbgEx();
    return status;
}

static
NTSTATUS check_nfs41_offload_write_args(
    PRX_CONTEXT RxContext)
{
    NTSTATUS status = STATUS_SUCCESS;
    __notnull PMRX_SRV_OPEN SrvOpen = RxContext->pRelevantSrvOpen;
    __notnull PNFS41_V_NET_ROOT_EXTENSION VNetRootContext =
        NFS41GetVNetRootExtension(SrvOpen->pVNetRoot);
    __notnull PNFS41_FCB nfs41_fcb = NFS41GetFcbExtension(RxContext->pFcb);

    /* access checks */
    if (VNetRootContext->read_only) {
        status = STATUS_MEDIA_WRITE_PROTECTED;
        goto out;
    }
    if (!(SrvOpen->DesiredAccess &
        (FILE_WRITE_DATA|FILE_WRITE_ATTRIBUTES))) {
        status = STATUS_ACCESS_DENIED;
        goto out;
    }

    if (nfs41_fcb->StandardInfo.Directory) {
        status = STATUS_FILE_IS_A_DIRECTORY;
        goto out;
    }
out:
    return status;
}

static
NTSTATUS nfs41_OffloadWrite(
    IN OUT PRX_CONTEXT RxContext)
{
    PNFS41_DEVICE_EXTENSION restrict DevExt =
        NFS41GetDeviceExtensionFromRxContext(RxContext);
    NTSTATUS status = STATUS_INVALID_DEVICE_REQUEST;
    nfs41_updowncall_entry *entry = NULL;
    __notnull PMRX_SRV_OPEN SrvOpen = RxContext->pRelevantSrvOpen;
    __notnull PNFS41_SRV_OPEN nfs41_srvopen = NFS41GetSrvOpenExtension(SrvOpen);
    __notnull PNFS41_V_NET_ROOT_EXTENSION pVNetRootContext =
        NFS41GetVNetRootExtension(SrvOpen->pVNetRoot);
    __notnull PNFS41_NETROOT_EXTENSION pNetRootContext =
        NFS41GetNetRootExtension(SrvOpen->pVNetRoot->pNetRoot);
    __notnull const XXCTL_LOWIO_COMPONENT *FsCtl =
        &RxContext->LowIoContext.ParamsFor.FsCtl;
    offloadcontext_entry *src_oce = NULL;
    bool src_fcb_locked_exclusive = false;
    bool dest_fcb_locked_exclusive = false;

    struct {
        LONGLONG    srcfileoffset;
        LONGLONG    destfileoffset;
        LONGLONG    bytecount;
    } dd;

    DbgEn();

    LONGLONG io_delay;
    RxContext->IoStatusBlock.Information = 0;

    status = check_nfs41_offload_write_args(RxContext);
    if (status)
        goto out;

    if (FsCtl->pInputBuffer == NULL) {
        status = STATUS_INVALID_USER_BUFFER;
        goto out;
    }
    if (FsCtl->pOutputBuffer == NULL) {
        status = STATUS_INVALID_USER_BUFFER;
        goto out;
    }
    if (FsCtl->InputBufferLength < sizeof(FSCTL_OFFLOAD_WRITE_INPUT)) {
        DbgP("nfs41_OffloadWrite: "
            "buffer too small for FSCTL_OFFLOAD_WRITE_INPUT\n");
        status = STATUS_BUFFER_TOO_SMALL;
        goto out;
    }
    if (FsCtl->OutputBufferLength < sizeof(FSCTL_OFFLOAD_WRITE_OUTPUT)) {
        DbgP("nfs41_OffloadWrite: "
            "buffer too small for FSCTL_OFFLOAD_WRITE_OUTPUT\n");
        status = STATUS_BUFFER_TOO_SMALL;
        goto out;
    }

    const PFSCTL_OFFLOAD_WRITE_INPUT owi =
        (const PFSCTL_OFFLOAD_WRITE_INPUT)FsCtl->pInputBuffer;
    PFSCTL_OFFLOAD_WRITE_OUTPUT owo =
        (PFSCTL_OFFLOAD_WRITE_OUTPUT)FsCtl->pOutputBuffer;

    offloadcontext_entry *unvalidated_src_oce;

    /*
     * Peel |offloadcontext_entry| pointer from token...
     */
    unvalidated_src_oce =
        *((void **)(&(((STORAGE_OFFLOAD_TOKEN *)(&owi->Token[0]))->Token[0])));
#ifdef DEBUG_FSCTL_OFFLOAD_READWRITE
    DbgP("nfs41_OffloadWrite: "
        "unvalidated_src_oce=0x%p\n", unvalidated_src_oce);
#endif /* DEBUG_FSCTL_OFFLOAD_READWRITE */

    /*
     * ... and validate it (and take a shared lock if validation was
     * successful, so nobody can delete the context while we use it)!
     */
    src_oce = nfs41_find_offloadcontext_acquireshared(DevExt,
        unvalidated_src_oce);
    if (src_oce == NULL) {
        DbgP("nfs41_OffloadWrite: "
            "nfs41_find_offloadcontext_acquireshared() failed\n");
        status = STATUS_INVALID_PARAMETER;
        goto out;
    }

    DbgP("nfs41_OffloadWrite: src_oce=0x%p\n", src_oce);

    /* Check safeguard... */
    if ((src_oce->token.TokenType[0] != 'N') ||
        (src_oce->token.TokenType[1] != 'F') ||
        (src_oce->token.TokenType[2] != 'S') ||
        (src_oce->token.TokenType[3] != '4')) {
        DbgP("nfs41_OffloadWrite: "
            "token in src_oce=0x%p not a 'NFS4' token\n",
            src_oce);
        status = STATUS_INVALID_PARAMETER;
        goto out;
    }

    /*
     * FIXME: We should validate the length passed as
     * |FSCTL_OFFLOAD_READ_INPUT.CopyLength| here better, because it is
     * also used as some kind of access control to different parts of a
     * file
     */
    dd.srcfileoffset    = src_oce->src_fileoffset + owi->TransferOffset;
    dd.destfileoffset   = owi->FileOffset;
    dd.bytecount        = owi->CopyLength;

    DbgP("nfs41_OffloadWrite: "
        "dd=(srcfileoffset=%lld,"
        "destfileoffset=%lld,"
        "bytecount=%lld)\n",
        (long long)dd.srcfileoffset,
        (long long)dd.destfileoffset,
        (long long)dd.bytecount);

    if (dd.bytecount == 0LL) {
        status = STATUS_SUCCESS;
        goto out;
    }

    PNFS41_SRV_OPEN src_nfs41_srvopen =
        NFS41GetSrvOpenExtension(src_oce->src_fobx->pSrvOpen);

    /*
     * Note that |src_oce->src_fobx->pSrvOpen->pFcb == RxContext->pFcb| works because
     * |RxAcquireExclusiveFcbResourceInMRx()| allows recursive locking
     */

    status = RxAcquireExclusiveFcbResourceInMRx(src_oce->src_fobx->pSrvOpen->pFcb);
    if (!NT_SUCCESS(status)) {
        DbgP("nfs41_OffloadWrite: "
            "RxAcquireExclusiveFcbResourceInMRx() failed, status=0x%lx\n",
            status);
        goto out;
    }
    src_fcb_locked_exclusive = true;

    status = RxAcquireExclusiveFcbResourceInMRx(RxContext->pFcb);
    if (!NT_SUCCESS(status)) {
        DbgP("nfs41_OffloadWrite: "
            "RxAcquireExclusiveFcbResourceInMRx() failed, status=0x%lx\n",
            status);
        goto out;
    }
    dest_fcb_locked_exclusive = true;

    /*
     * NFSv4.2 COPY is basically a "write" operation, but happens
     * only on the NFS server side. We need to flush our NFS client
     * cache for the src file, flush+purge the dest file, and wait
     * in both cases for the kernel lazy writer before doing the COPY,
     * to avoid that we have outstanding writes in the kernel cache at
     * the same location where the COPY should do it's work.
     */
    DbgP("nfs41_OffloadWrite: flushing src file '%wZ'\n",
        src_oce->src_fobx->pSrvOpen->pAlreadyPrefixedName);
    (void)RxFlushFcbInSystemCache((PFCB)src_oce->src_fobx->pSrvOpen->pFcb, TRUE);

    DbgP("nfs41_OffloadWrite: flush+purge dest file '%wZ'\n",
        RxContext->pRelevantSrvOpen->pAlreadyPrefixedName);
    (void)RxPurgeFcbInSystemCache((PFCB)RxContext->pFcb, NULL, 0L, TRUE, TRUE);

    status = nfs41_UpcallCreate(DevExt,
        NFS41_SYSOP_FSCTL_OFFLOAD_DATACOPY,
        &nfs41_srvopen->sec_ctx,
        pVNetRootContext->session,
        nfs41_srvopen->nfs41_open_state,
        pNetRootContext->nfs41d_version,
        SrvOpen->pAlreadyPrefixedName,
        &entry);

    if (status)
        goto out;

    entry->u.DuplicateData.src_state = src_nfs41_srvopen->nfs41_open_state;
    entry->u.DuplicateData.srcfileoffset = dd.srcfileoffset;
    entry->u.DuplicateData.destfileoffset = dd.destfileoffset;
    entry->u.DuplicateData.bytecount = dd.bytecount;

    /* Add extra timeout depending on file size */
    io_delay = pVNetRootContext->timeout +
        EXTRA_TIMEOUT_PER_BYTE(entry->u.DuplicateData.bytecount);

    status = nfs41_UpcallWaitForReply(DevExt, entry, io_delay);
    if (status) {
        /* Timeout - |nfs41_downcall()| will free |entry|+contents */
        entry = NULL;
        goto out;
    }

    if (!entry->status) {
        DbgP("nfs41_OffloadWrite: SUCCESS\n");

        owo->Size = sizeof(FSCTL_OFFLOAD_READ_OUTPUT);
        owo->Flags = 0;
        owo->LengthWritten = dd.bytecount;

        RxContext->CurrentIrp->IoStatus.Status = status = STATUS_SUCCESS;
        RxContext->InformationToReturn = sizeof(FSCTL_OFFLOAD_READ_OUTPUT);
    }
    else {
        DbgP("nfs41_OffloadWrite: "
            "FAILURE, entry->status=0x%lx\n", entry->status);
        status = map_setfile_error(entry->status);
        RxContext->CurrentIrp->IoStatus.Status = status;
        RxContext->IoStatusBlock.Information = 0;
    }

out:
    if (src_fcb_locked_exclusive) {
        RxReleaseFcbResourceInMRx(src_oce->src_fobx->pSrvOpen->pFcb);
    }

    if (dest_fcb_locked_exclusive) {
        RxReleaseFcbResourceInMRx(RxContext->pFcb);
    }

    if (src_oce) {
        /* Release resource we obtained in shared mode */
        ExReleaseResourceLite(&src_oce->resource);
    }

    if (entry) {
        nfs41_UpcallDestroy(entry);
    }

    DbgEx();
    return status;
}

static
NTSTATUS check_nfs41_queryidmapinfo_args(
    PRX_CONTEXT RxContext)
{
    NTSTATUS status = STATUS_SUCCESS;
    XXCTL_LOWIO_COMPONENT *FsCtl =
        &RxContext->LowIoContext.ParamsFor.FsCtl;

    if (FsCtl->pInputBuffer == NULL) {
        DbgP("check_nfs41_queryidmapinfo_args: "
            "FsCtl->pInputBuffer == NULL\n");
        status = STATUS_INVALID_USER_BUFFER;
        goto out;
    }

    if (FsCtl->InputBufferLength <
        sizeof(FILE_NFS41_QUERY_IDMAP_INFORMATION)) {
        DbgP("check_nfs41_queryidmapinfo_args: "
            "input buffer too small\n");
        status = STATUS_BUFFER_TOO_SMALL;
        goto out;
    }

    if (FsCtl->pOutputBuffer == NULL) {
        DbgP("check_nfs41_queryidmapinfo_args: "
            "FsCtl->pOutputBuffer == NULL\n");
        status = STATUS_INVALID_USER_BUFFER;
        goto out;
    }

out:
    return status;
}

static
NTSTATUS nfs41_QueryIdmapInfo(
    IN OUT PRX_CONTEXT RxContext)
{
    PNFS41_DEVICE_EXTENSION restrict DevExt =
        NFS41GetDeviceExtensionFromRxContext(RxContext);
    NTSTATUS status = STATUS_INVALID_DEVICE_REQUEST;
    nfs41_updowncall_entry *entry = NULL;
    __notnull PMRX_SRV_OPEN SrvOpen = RxContext->pRelevantSrvOpen;
    __notnull PNFS41_SRV_OPEN nfs41_srvopen = NFS41GetSrvOpenExtension(SrvOpen);
    __notnull PNFS41_V_NET_ROOT_EXTENSION pVNetRootContext =
        NFS41GetVNetRootExtension(SrvOpen->pVNetRoot);
    __notnull PNFS41_NETROOT_EXTENSION pNetRootContext =
        NFS41GetNetRootExtension(SrvOpen->pVNetRoot->pNetRoot);
    __notnull XXCTL_LOWIO_COMPONENT *FsCtl =
        &RxContext->LowIoContext.ParamsFor.FsCtl;
    __notnull const PFILE_NFS41_QUERY_IDMAP_INFORMATION inqueryinfobuffer =
        (const PFILE_NFS41_QUERY_IDMAP_INFORMATION)FsCtl->pInputBuffer;
    __notnull char * out_textinfo_buffer =
        (char *)FsCtl->pOutputBuffer;
    ULONG out_textinfo_buffer_len = FsCtl->OutputBufferLength;

    DbgEn();

    RxContext->IoStatusBlock.Information = 0;

    status = check_nfs41_queryidmapinfo_args(RxContext);
    if (status) {
        DbgP("nfs41_QueryIdmapInfo: "
            "check_nfs41_queryidmapinfo_args() failed with status=0x%lx\n",
            (long)status);
        goto out;
    }

    status = nfs41_UpcallCreate(DevExt,
        NFS41_SYSOP_FSCTL_QUERY_IDMAP_INFO,
        &nfs41_srvopen->sec_ctx,
        pVNetRootContext->session,
        nfs41_srvopen->nfs41_open_state,
        pNetRootContext->nfs41d_version,
        SrvOpen->pAlreadyPrefixedName,
        &entry);

    if (status)
        goto out;

    entry->u.QueryIdmapInfo.OutputFormat = inqueryinfobuffer->OutputFormat;
    entry->u.QueryIdmapInfo.BufferSize = out_textinfo_buffer_len;

    /* lock the buffer for write access in user space */
    entry->u.QueryIdmapInfo.BufferMdl = IoAllocateMdl(
        out_textinfo_buffer,
        out_textinfo_buffer_len,
        FALSE, FALSE, NULL);
    if (entry->u.QueryIdmapInfo.BufferMdl == NULL) {
        status = STATUS_INTERNAL_ERROR;
        DbgP("nfs41_QueryIdmapInfo: IoAllocateMdl() failed\n");
        goto out;
    }

#pragma warning( push )
/*
 * C28145: "The opaque MDL structure should not be modified by a
 * driver.", |MDL_MAPPING_CAN_FAIL| is the exception
 */
#pragma warning (disable : 28145)
    entry->u.QueryIdmapInfo.BufferMdl->MdlFlags |=
        MDL_MAPPING_CAN_FAIL;
#pragma warning( pop )
    status = nfs41_ProbeAndLockKernelPages(
        entry->u.QueryIdmapInfo.BufferMdl,
        IoModifyAccess);
    if (status) {
        DbgP("nfs41_QueryIdmapInfo: "
            "nfs41_ProbeAndLockKernelPages() failed, status=0x%lx\n",
            (long)status);
        goto out;
    }

    status = nfs41_UpcallWaitForReply(DevExt, entry, pVNetRootContext->timeout);
    if (status) {
        /* Timeout - |nfs41_downcall()| will free |entry|+contents */
        entry = NULL;
        goto out;
    }

    if (entry->status == NO_ERROR) {
        DbgP("nfs41_QueryIdmapInfo: SUCCESS\n");

        if (entry->u.QueryIdmapInfo.buffer_overflow) {
            DbgP("nfs41_QueryIdmapInfo: buffer_overflow: "
                "need at least a buffer with %ld bytes\n",
                (long)entry->u.QueryIdmapInfo.returned_size);
            status = RxContext->CurrentIrp->IoStatus.Status =
                STATUS_BUFFER_OVERFLOW;
            RxContext->IoStatusBlock.Information =
                (ULONG_PTR)entry->u.QueryIdmapInfo.returned_size;
        }
        else {
            status = RxContext->CurrentIrp->IoStatus.Status =
                STATUS_SUCCESS;
            RxContext->IoStatusBlock.Information =
                (ULONG_PTR)entry->u.QueryIdmapInfo.returned_size;
        }
    }
    else {
        DbgP("nfs41_QueryIdmapInfo: FAILURE, entry->status=0x%lx\n",
            entry->status);

        status = map_setfile_error(entry->status);

        RxContext->CurrentIrp->IoStatus.Status = status;
        RxContext->IoStatusBlock.Information = 0;
    }

out:
    if (entry) {
        if (entry->u.QueryIdmapInfo.BufferMdl) {
            (void)nfs41_UnlockKernelPages(
                entry->u.QueryIdmapInfo.BufferMdl);
            IoFreeMdl(entry->u.QueryIdmapInfo.BufferMdl);
            entry->u.QueryIdmapInfo.BufferMdl = NULL;
        }

        nfs41_UpcallDestroy(entry);
    }

    DbgEx();
    return status;
}

NTSTATUS marshal_nfs41_queryidmapinfo(
    nfs41_updowncall_entry *entry,
    unsigned char *buf,
    ULONG buf_len,
    ULONG *len)
{
    NTSTATUS status = STATUS_SUCCESS;
    ULONG header_len = 0;
    unsigned char *tmp = buf;

    status = marshal_nfs41_header(entry, tmp, buf_len, len);
    if (status)
        goto out;
    tmp += *len;

    header_len = *len + sizeof(ULONG) + sizeof(ULONG) +
        sizeof(HANDLE);
    if (header_len > buf_len) {
        DbgP("marshal_nfs41_queryidmapinfo: "
            "upcall buffer too small: header_len(=%ld) > buf_len(=%ld)\n",
            (long)header_len, (long)buf_len);
        status = STATUS_INSUFFICIENT_RESOURCES;
        goto out;
    }

    UPDOWNCALL_MEMCPY(tmp, &entry->u.QueryIdmapInfo.OutputFormat,
        sizeof(entry->u.QueryIdmapInfo.OutputFormat));
    tmp += sizeof(entry->u.QueryIdmapInfo.OutputFormat);
    UPDOWNCALL_MEMCPY(tmp, &entry->u.QueryIdmapInfo.BufferSize,
        sizeof(entry->u.QueryIdmapInfo.BufferSize));
    tmp += sizeof(entry->u.QueryIdmapInfo.BufferSize);

    if (entry->u.QueryIdmapInfo.BufferMdl) {
        status = nfs41_MapLockedPagesInNfsDaemonAddressSpace(
            &entry->u.QueryIdmapInfo.Buffer,
            entry->u.QueryIdmapInfo.BufferMdl,
            MmCached,
            NormalPagePriority|MdlMappingNoExecute);
        if (status != STATUS_SUCCESS) {
            print_error("marshal_nfs41_queryidmapinfo: "
                "nfs41_MapLockedPagesInNfsDaemonAddressSpace() failed, "
                "status=0x%lx\n",
                (long)status);
            goto out;
        }
    }
    UPDOWNCALL_MEMCPY(tmp, &entry->u.QueryIdmapInfo.Buffer,
        sizeof(entry->u.QueryIdmapInfo.Buffer));
    tmp += sizeof(sizeof(entry->u.QueryIdmapInfo.Buffer));

    *len = (ULONG)(tmp - buf);
    if (*len != header_len) {
        DbgP("marshal_nfs41_queryidmapinfo: "
            "*len(=%ld) != header_len(=%ld)\n",
            (long)*len, (long)header_len);
        status = STATUS_INSUFFICIENT_RESOURCES;
        goto out;
    }

    DbgP("marshal_nfs41_queryidmapinfo: name='%wZ' "
        "buffersize=0x%lx, buffer=0x%p\n",
         entry->filename,
         (long)entry->u.QueryIdmapInfo.BufferSize,
         (void *)entry->u.QueryIdmapInfo.Buffer);
out:
    return status;
}

NTSTATUS unmarshal_nfs41_queryidmapinfo(
    nfs41_updowncall_entry *cur,
    const unsigned char *restrict *restrict buf)
{
    NTSTATUS status = STATUS_SUCCESS;

    if (cur->u.QueryIdmapInfo.Buffer) {
        (void)nfs41_UnmapLockedKernelPagesInNfsDaemonAddressSpace(
            cur->u.QueryIdmapInfo.Buffer,
            cur->u.QueryIdmapInfo.BufferMdl);
        cur->u.QueryIdmapInfo.Buffer = NULL;
    }

    UPDOWNCALL_MEMCPY(&cur->u.QueryIdmapInfo.buffer_overflow,
        *buf, sizeof(BOOLEAN));
    *buf += sizeof(BOOLEAN);
    UPDOWNCALL_MEMCPY(&cur->u.QueryIdmapInfo.returned_size,
        *buf, sizeof(ULONG));
    *buf += sizeof(ULONG);

    DbgP("unmarshal_nfs41_queryidmapinfo: "
        "buffer_overflow=%d returned_size=%lu\n",
        (int)cur->u.QueryIdmapInfo.buffer_overflow,
        cur->u.QueryIdmapInfo.returned_size);

    return status;
}

static
NTSTATUS map_fsctl_deleg_error(
    DWORD error)
{
    switch (error) {
    case NO_ERROR:                          return STATUS_SUCCESS;
    case ERROR_DIR_NOT_EMPTY:               return STATUS_DIRECTORY_NOT_EMPTY;
    case ERROR_FILE_EXISTS:                 return STATUS_OBJECT_NAME_COLLISION;
    case ERROR_FILE_NOT_FOUND:              return STATUS_OBJECT_NAME_NOT_FOUND;
    case ERROR_PATH_NOT_FOUND:              return STATUS_OBJECT_PATH_NOT_FOUND;
    case ERROR_ACCESS_DENIED:               return STATUS_ACCESS_DENIED;
    case ERROR_DIRECTORY_NOT_SUPPORTED:     return STATUS_FILE_IS_A_DIRECTORY;
    case ERROR_FILE_INVALID:                return STATUS_FILE_INVALID;
    case ERROR_NOT_SAME_DEVICE:             return STATUS_NOT_SAME_DEVICE;
    case ERROR_CALL_NOT_IMPLEMENTED:        return STATUS_NOT_IMPLEMENTED;
    case ERROR_NOT_SUPPORTED:               return STATUS_NOT_SUPPORTED;
    case ERROR_NETWORK_ACCESS_DENIED:       return STATUS_NETWORK_ACCESS_DENIED;
    case ERROR_NETNAME_DELETED:             return STATUS_NETWORK_NAME_DELETED;
    case ERROR_BUFFER_OVERFLOW:             return STATUS_INSUFFICIENT_RESOURCES;
    case ERROR_DISK_FULL:                   return STATUS_DISK_FULL;
    case ERROR_DISK_QUOTA_EXCEEDED:         return STATUS_DISK_QUOTA_EXCEEDED;
    case ERROR_FILE_TOO_LARGE:              return STATUS_FILE_TOO_LARGE;
    case ERROR_INSUFFICIENT_BUFFER:         return STATUS_BUFFER_TOO_SMALL;
    case ERROR_MORE_DATA:                   return STATUS_BUFFER_OVERFLOW;
    case ERROR_INVALID_NAME:                return STATUS_OBJECT_NAME_INVALID;
    case ERROR_INTERNAL_ERROR:              return STATUS_INTERNAL_ERROR;
    /*
     * deleg control errors
     */
    /* |ERROR_NOT_FOUND| - see |handle_querydelegationinfo()| */
    case ERROR_NOT_FOUND:                   return STATUS_NOT_FOUND;
    default:
        print_error("map_fsctl_deleg_error: "
            "failed to map windows ERROR_0x%lx to NTSTATUS; "
            "defaulting to STATUS_INVALID_PARAMETER\n",
            (long)error);
    case ERROR_INVALID_PARAMETER:       return STATUS_INVALID_PARAMETER;
    }
}

static
NTSTATUS check_nfs41_querydelegationinfo_args(
    PRX_CONTEXT RxContext)
{
    XXCTL_LOWIO_COMPONENT *FsCtl =
        &RxContext->LowIoContext.ParamsFor.FsCtl;

    if (FsCtl->pOutputBuffer == NULL)
        return STATUS_INVALID_USER_BUFFER;

    if (FsCtl->OutputBufferLength <
        sizeof(FILE_NFS41_QUERY_DELEGATION_INFORMATION)) {
        RxContext->InformationToReturn =
            sizeof(FILE_NFS41_QUERY_DELEGATION_INFORMATION);
        return STATUS_BUFFER_TOO_SMALL;
    }

    return STATUS_SUCCESS;
}

static
NTSTATUS nfs41_QueryDelegationInfo(
    IN OUT PRX_CONTEXT RxContext)
{
    PNFS41_DEVICE_EXTENSION restrict DevExt =
        NFS41GetDeviceExtensionFromRxContext(RxContext);
    NTSTATUS status;
    nfs41_updowncall_entry *entry = NULL;
    PMRX_SRV_OPEN SrvOpen = RxContext->pRelevantSrvOpen;
    PNFS41_SRV_OPEN nfs41_srvopen = NFS41GetSrvOpenExtension(SrvOpen);
    PNFS41_V_NET_ROOT_EXTENSION pVNetRootContext =
        NFS41GetVNetRootExtension(SrvOpen->pVNetRoot);
    PNFS41_NETROOT_EXTENSION pNetRootContext =
        NFS41GetNetRootExtension(SrvOpen->pVNetRoot->pNetRoot);
    XXCTL_LOWIO_COMPONENT *FsCtl =
        &RxContext->LowIoContext.ParamsFor.FsCtl;
    PFILE_NFS41_QUERY_DELEGATION_INFORMATION output =
        (PFILE_NFS41_QUERY_DELEGATION_INFORMATION)FsCtl->pOutputBuffer;

    DbgEn();
    RxContext->IoStatusBlock.Information = 0;

    status = check_nfs41_querydelegationinfo_args(RxContext);
    if (status)
        goto out;

    status = nfs41_UpcallCreate(DevExt,
        NFS41_SYSOP_FSCTL_QUERY_DELEGATION_INFO,
        &nfs41_srvopen->sec_ctx,
        pVNetRootContext->session,
        nfs41_srvopen->nfs41_open_state,
        pNetRootContext->nfs41d_version,
        SrvOpen->pAlreadyPrefixedName,
        &entry);
    if (status)
        goto out;

    status = nfs41_UpcallWaitForReply(DevExt, entry, pVNetRootContext->timeout);
    if (status) {
        /* |nfs41_downcall()| owns an abandoned entry */
        entry = NULL;
        goto out;
    }

    if (entry->status != NO_ERROR) {
        status = map_fsctl_deleg_error(entry->status);
        RxContext->CurrentIrp->IoStatus.Status = status;
        goto out;
    }

    output->FsId.Major  = entry->u.QueryDelegationInfo.fsid_major;
    output->FsId.Minor  = entry->u.QueryDelegationInfo.fsid_minor;
    output->FileId      = entry->u.QueryDelegationInfo.fileid;
    output->DelegType   = entry->u.QueryDelegationInfo.deleg_type;
    output->Reserved0   = 0UL;

    status = RxContext->CurrentIrp->IoStatus.Status = STATUS_SUCCESS;
    RxContext->IoStatusBlock.Information = sizeof(*output);

out:
    if (entry)
        nfs41_UpcallDestroy(entry);
    DbgEx();
    return status;
}

NTSTATUS marshal_nfs41_querydelegationinfo(
    nfs41_updowncall_entry *entry,
    unsigned char *buf,
    ULONG buf_len,
    ULONG *len)
{
    /* This operation has no payload */
    return marshal_nfs41_header(entry, buf, buf_len, len);
}

NTSTATUS unmarshal_nfs41_querydelegationinfo(
    nfs41_updowncall_entry *cur,
    const unsigned char *restrict *restrict buf)
{
    UPDOWNCALL_MEMCPY(&cur->u.QueryDelegationInfo.fsid_major,
        *buf, sizeof(cur->u.QueryDelegationInfo.fsid_major));
    *buf += sizeof(cur->u.QueryDelegationInfo.fsid_major);
    UPDOWNCALL_MEMCPY(&cur->u.QueryDelegationInfo.fsid_minor,
        *buf, sizeof(cur->u.QueryDelegationInfo.fsid_minor));
    *buf += sizeof(cur->u.QueryDelegationInfo.fsid_minor);
    UPDOWNCALL_MEMCPY(&cur->u.QueryDelegationInfo.fileid,
        *buf, sizeof(cur->u.QueryDelegationInfo.fileid));
    *buf += sizeof(cur->u.QueryDelegationInfo.fileid);
    UPDOWNCALL_MEMCPY(&cur->u.QueryDelegationInfo.deleg_type,
        *buf, sizeof(cur->u.QueryDelegationInfo.deleg_type));
    *buf += sizeof(cur->u.QueryDelegationInfo.deleg_type);
    return STATUS_SUCCESS;
}


static NTSTATUS nfs41_RequestDelegation(
    IN OUT PRX_CONTEXT RxContext)
{
    PNFS41_DEVICE_EXTENSION restrict DevExt =
        NFS41GetDeviceExtensionFromRxContext(RxContext);
    NTSTATUS status;
    nfs41_updowncall_entry *entry = NULL;
    PMRX_SRV_OPEN SrvOpen = RxContext->pRelevantSrvOpen;
    PNFS41_SRV_OPEN nfs41_srvopen = NFS41GetSrvOpenExtension(SrvOpen);
    PNFS41_V_NET_ROOT_EXTENSION pVNetRootContext =
        NFS41GetVNetRootExtension(SrvOpen->pVNetRoot);
    PNFS41_NETROOT_EXTENSION pNetRootContext =
        NFS41GetNetRootExtension(SrvOpen->pVNetRoot->pNetRoot);
    XXCTL_LOWIO_COMPONENT *FsCtl =
        &RxContext->LowIoContext.ParamsFor.FsCtl;
    const nfs41_open_delegation_type *input;
    PFILE_NFS41_REQUEST_DELEGATION_RESULT output;

    RxContext->IoStatusBlock.Information = 0;

    if ((FsCtl->pInputBuffer == NULL) ||
        (FsCtl->InputBufferLength != sizeof(*input)))
        return STATUS_INVALID_PARAMETER;

    input = (const nfs41_open_delegation_type *)FsCtl->pInputBuffer;
    if ((*input != NFS41_OPEN_DELEGATE_READ) &&
        (*input != NFS41_OPEN_DELEGATE_WRITE))
        return STATUS_INVALID_PARAMETER;

    if ((FsCtl->pOutputBuffer == NULL) ||
        (FsCtl->OutputBufferLength <
        sizeof(FILE_NFS41_REQUEST_DELEGATION_RESULT))) {
        RxContext->InformationToReturn =
            sizeof(FILE_NFS41_REQUEST_DELEGATION_RESULT);
        return STATUS_BUFFER_TOO_SMALL;
    }
    output = (PFILE_NFS41_REQUEST_DELEGATION_RESULT)FsCtl->pOutputBuffer;

    status = nfs41_UpcallCreate(DevExt,
        NFS41_SYSOP_FSCTL_REQUEST_DELEGATION,
        &nfs41_srvopen->sec_ctx,
        pVNetRootContext->session,
        nfs41_srvopen->nfs41_open_state,
        pNetRootContext->nfs41d_version,
        SrvOpen->pAlreadyPrefixedName,
        &entry);
    if (status)
        goto out;

    entry->u.RequestDelegation.requested_type = (ULONG)*input;
    nfs41_srvopen->want_deleg =
        (*input == NFS41_OPEN_DELEGATE_READ) ?
        OPEN4_SHARE_ACCESS_WANT_READ_DELEG : OPEN4_SHARE_ACCESS_WANT_WRITE_DELEG;

    status = nfs41_UpcallWaitForReply(DevExt, entry, pVNetRootContext->timeout);
    if (status) {
        /* Timeout - |nfs41_downcall()| will free |entry|+contents */
        entry = NULL;
        goto out;
    }

    if (entry->status != NO_ERROR) {
        status = map_fsctl_deleg_error(entry->status);
        RxContext->CurrentIrp->IoStatus.Status = status;
        goto out;
    }

    output->DelegType = (nfs41_open_delegation_type)
        entry->u.RequestDelegation.deleg_type;
    output->WhyNoDelegation = (nfs41_why_no_delegation)
        entry->u.RequestDelegation.why_no_delegation;

    status = RxContext->CurrentIrp->IoStatus.Status = STATUS_SUCCESS;
    RxContext->IoStatusBlock.Information = sizeof(*output);
out:
    if (entry)
        nfs41_UpcallDestroy(entry);
    return status;
}

static NTSTATUS nfs41_ReturnDelegation(
    IN OUT PRX_CONTEXT RxContext)
{
    PNFS41_DEVICE_EXTENSION restrict DevExt =
        NFS41GetDeviceExtensionFromRxContext(RxContext);
    NTSTATUS status;
    nfs41_updowncall_entry *entry = NULL;
    PMRX_SRV_OPEN SrvOpen = RxContext->pRelevantSrvOpen;
    PNFS41_SRV_OPEN nfs41_srvopen = NFS41GetSrvOpenExtension(SrvOpen);
    PNFS41_V_NET_ROOT_EXTENSION pVNetRootContext =
        NFS41GetVNetRootExtension(SrvOpen->pVNetRoot);
    PNFS41_NETROOT_EXTENSION pNetRootContext =
        NFS41GetNetRootExtension(SrvOpen->pVNetRoot->pNetRoot);
    XXCTL_LOWIO_COMPONENT *FsCtl =
        &RxContext->LowIoContext.ParamsFor.FsCtl;

    RxContext->IoStatusBlock.Information = 0;

    if (FsCtl->InputBufferLength != 0)
        return STATUS_INVALID_PARAMETER;

    status = nfs41_UpcallCreate(DevExt,
        NFS41_SYSOP_FSCTL_RETURN_DELEGATION,
        &nfs41_srvopen->sec_ctx,
        pVNetRootContext->session,
        nfs41_srvopen->nfs41_open_state,
        pNetRootContext->nfs41d_version,
        SrvOpen->pAlreadyPrefixedName,
        &entry);
    if (status)
        goto out;

    nfs41_srvopen->want_deleg = OPEN4_SHARE_ACCESS_WANT_NO_DELEG;

    status = nfs41_UpcallWaitForReply(DevExt, entry, pVNetRootContext->timeout);
    if (status) {
        /* Timeout - |nfs41_downcall()| will free |entry|+contents */
        entry = NULL;
        goto out;
    }

    if (entry->status != NO_ERROR) {
        status = map_fsctl_deleg_error(entry->status);
        RxContext->CurrentIrp->IoStatus.Status = status;
        goto out;
    }

    status = RxContext->CurrentIrp->IoStatus.Status = STATUS_SUCCESS;
out:
    if (entry)
        nfs41_UpcallDestroy(entry);
    return status;
}

NTSTATUS marshal_nfs41_requestdelegation(
    nfs41_updowncall_entry *entry,
    unsigned char *buf,
    ULONG buf_len,
    ULONG *len)
{
    NTSTATUS status;
    ULONG required;
    unsigned char *tmp = buf;

    status = marshal_nfs41_header(entry, tmp, buf_len, len);
    if (status)
        return status;
    tmp += *len;

    required = *len + sizeof(entry->u.RequestDelegation.requested_type);
    if (required > buf_len)
        return STATUS_INSUFFICIENT_RESOURCES;

    UPDOWNCALL_MEMCPY(tmp, &entry->u.RequestDelegation.requested_type,
        sizeof(entry->u.RequestDelegation.requested_type));
    tmp += sizeof(entry->u.RequestDelegation.requested_type);
    *len = (ULONG)(tmp - buf);
    return STATUS_SUCCESS;
}

NTSTATUS unmarshal_nfs41_requestdelegation(
    nfs41_updowncall_entry *cur,
    const unsigned char *restrict *restrict buf)
{
    UPDOWNCALL_MEMCPY(&cur->u.RequestDelegation.deleg_type, *buf,
        sizeof(cur->u.RequestDelegation.deleg_type));
    *buf += sizeof(cur->u.RequestDelegation.deleg_type);
    UPDOWNCALL_MEMCPY(&cur->u.RequestDelegation.why_no_delegation, *buf,
        sizeof(cur->u.RequestDelegation.why_no_delegation));
    *buf += sizeof(cur->u.RequestDelegation.why_no_delegation);
    return STATUS_SUCCESS;
}

NTSTATUS nfs41_FsCtl(
    IN OUT PRX_CONTEXT RxContext)
{
    NTSTATUS status = STATUS_INVALID_DEVICE_REQUEST;
#ifdef DEBUG_FSCTL
    DbgEn();
    print_debug_header(RxContext);
#endif
    FsRtlEnterFileSystem();

    const ULONG fscontrolcode =
        RxContext->LowIoContext.ParamsFor.FsCtl.FsControlCode;

    switch (fscontrolcode) {
    case FSCTL_SET_REPARSE_POINT:
        status = nfs41_SetReparsePoint(RxContext);
        break;
    case FSCTL_GET_REPARSE_POINT:
        status = nfs41_GetReparsePoint(RxContext);
        break;
    case FSCTL_QUERY_ALLOCATED_RANGES:
        status = nfs41_QueryAllocatedRanges(RxContext);
        break;
#ifndef NFS41_DRIVER_INTERCEPT_SET_SPARSE
    case FSCTL_SET_SPARSE:
        status = nfs41_SetSparse(RxContext);
        break;
#endif /* !NFS41_DRIVER_INTERCEPT_SET_SPARSE */
    case FSCTL_SET_ZERO_DATA:
        status = nfs41_SetZeroData(RxContext);
        break;
    case FSCTL_DUPLICATE_EXTENTS_TO_FILE:
        status = nfs41_DuplicateData(RxContext);
        break;
    case FSCTL_OFFLOAD_READ:
        status = nfs41_OffloadRead(RxContext);
        break;
    case FSCTL_OFFLOAD_WRITE:
        status = nfs41_OffloadWrite(RxContext);
        break;
    case FSCTL_SET_PURGE_FAILURE_MODE:
        /*
         * We explicitly return here |STATUS_INVALID_DEVICE_REQUEST|, because
         * returning |STATUS_SUCCESS| like OpenAFS (see openafs.git commit
         * #0af079f2d03d1b76bd4221cb56b27091b5635fd0
         * (https://git.openafs.org/?p=openafs.git;a=commit;h=0af079f2d03d1b76bd4221cb56b27091b5635fd0))
         * somehow triggers Dpc-related crashes in
         * |KiProcessExpiredTimerList()|, e.g. when building gcc.
         */
        status = STATUS_INVALID_DEVICE_REQUEST;
        break;
    case FSCTL_NFS41_QUERY_IDMAP_INFO:
        status = nfs41_QueryIdmapInfo(RxContext);
        break;
    case FSCTL_NFS41_QUERY_DELEGATION_INFO:
        status = nfs41_QueryDelegationInfo(RxContext);
        break;
    case FSCTL_NFS41_REQUEST_DELEGATION:
        status = nfs41_RequestDelegation(RxContext);
        break;
    case FSCTL_NFS41_RETURN_DELEGATION:
        status = nfs41_ReturnDelegation(RxContext);
        break;
    default:
        break;
    }

#ifdef DEBUG_FSCTL
    const char *fsctl_str = fsctl2string(fscontrolcode);

    if (fsctl_str) {
        DbgP("nfs41_FsCtl: FsControlCode='%s', status=0x%lx\n",
            fsctl_str, (long)status);
    }
    else {
        DbgP("nfs41_FsCtl: FsControlCode=0x%lx, status=0x%lx\n",
            (unsigned long)fscontrolcode, (long)status);
    }
#endif /* DEBUG_FSCTL */

#ifdef DEBUG_FSCTL
    DbgEx();
#endif

    FsRtlExitFileSystem();
    return status;
}
