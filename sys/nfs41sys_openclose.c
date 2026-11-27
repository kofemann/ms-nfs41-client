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

#include <Ntstrsafe.h>
#include <wchar.h>
#include <stdbool.h>

#include "nfs41_build_features.h"
#include "nfs41sys_buildconfig.h"

#include "nfs41_driver.h"
#include "nfs41sys_debug.h"

#include "nfs41sys_driver.h"
#include "nfs41sys_util.h"

static
NTSTATUS nfs41_get_sec_ctx(
    IN enum _SECURITY_IMPERSONATION_LEVEL level,
    OUT PSECURITY_CLIENT_CONTEXT out_ctx)
{
    NTSTATUS status;
    SECURITY_SUBJECT_CONTEXT ctx;
    SECURITY_QUALITY_OF_SERVICE sec_qos;

    SeCaptureSubjectContext(&ctx);
    SeLockSubjectContext(&ctx);

    sec_qos.ContextTrackingMode = SECURITY_STATIC_TRACKING;
    sec_qos.ImpersonationLevel = level;
    sec_qos.Length = sizeof(SECURITY_QUALITY_OF_SERVICE);
    sec_qos.EffectiveOnly = 0;
    /*
     * Arg |ServerIsRemote| must be |FALSE|, otherwise processes
     * like Cygwin setup-x86_64.exe can fail during "Activation
     * Context" creation in
     * |SeCreateClientSecurityFromSubjectContext()| with
     * |STATUS_BAD_IMPERSONATION_LEVEL|
     */
    status = SeCreateClientSecurityFromSubjectContext(&ctx, &sec_qos,
        FALSE, out_ctx);
    if (status != STATUS_SUCCESS) {
        print_error("SeCreateClientSecurityFromSubjectContext "
            "failed with 0x%lx\n", (long)status);
    }
#ifdef DEBUG_SECURITY_TOKEN
    DbgP("Created client security token 0x%p\n", out_ctx->ClientToken);
#endif

    SeUnlockSubjectContext(&ctx);
    SeReleaseSubjectContext(&ctx);

    return status;
}

NTSTATUS marshal_nfs41_open(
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

    header_len = *len + unicode_filename_length_as_utf8(entry->filename) +
        1 * sizeof(tristate_bool) +
        7 * sizeof(ULONG) +
        1 * sizeof(BOOLEAN) +
        3 * sizeof(HANDLE) +
#ifdef NFS41_DRIVER_ALLOW_CREATEFILE_ACLS
        entry->u.Open.SdLength + 1 * sizeof(ULONG) +
#endif /* NFS41_DRIVER_ALLOW_CREATEFILE_ACLS */
        unicode_filename_length_as_utf8(&entry->u.Open.symlink);
    if (header_len > buf_len) {
        DbgP("marshal_nfs41_open: "
            "upcall buffer too small: header_len(=%ld) > buf_len(=%ld)\n",
            (long)header_len, (long)buf_len);
        status = STATUS_INSUFFICIENT_RESOURCES;
        goto out;
    }
    status = marshall_unicode_filename_as_utf8(&tmp, entry->filename);
    if (status) goto out;
    UPDOWNCALL_MEMCPY(tmp, &entry->u.Open.is_caseinsensitive_volume,
        sizeof(entry->u.Open.is_caseinsensitive_volume));
    tmp += sizeof(entry->u.Open.is_caseinsensitive_volume);
    UPDOWNCALL_MEMCPY(tmp, &entry->u.Open.isvolumemntpt,
        sizeof(entry->u.Open.isvolumemntpt));
    tmp += sizeof(entry->u.Open.isvolumemntpt);
    UPDOWNCALL_MEMCPY(tmp, &entry->u.Open.access_mask,
        sizeof(entry->u.Open.access_mask));
    tmp += sizeof(entry->u.Open.access_mask);
    UPDOWNCALL_MEMCPY(tmp, &entry->u.Open.access_mode,
        sizeof(entry->u.Open.access_mode));
    tmp += sizeof(entry->u.Open.access_mode);
    UPDOWNCALL_MEMCPY(tmp, &entry->u.Open.attrs, sizeof(entry->u.Open.attrs));
    tmp += sizeof(entry->u.Open.attrs);
    UPDOWNCALL_MEMCPY(tmp, &entry->u.Open.copts, sizeof(entry->u.Open.copts));
    tmp += sizeof(entry->u.Open.copts);
#ifdef NFS41_DRIVER_ALLOW_CREATEFILE_ACLS
    UPDOWNCALL_MEMCPY(tmp, &entry->u.Open.SdLength, sizeof(entry->u.Open.SdLength));
    tmp += sizeof(entry->u.Open.SdLength);
    if (entry->u.Open.SdLength) {
        UPDOWNCALL_MEMCPY(tmp, entry->u.Open.SdBuffer, entry->u.Open.SdLength);
        tmp += entry->u.Open.SdLength;
    }
#endif /* NFS41_DRIVER_ALLOW_CREATEFILE_ACLS */
    UPDOWNCALL_MEMCPY(tmp, &entry->u.Open.disp, sizeof(entry->u.Open.disp));
    tmp += sizeof(entry->u.Open.disp);
    UPDOWNCALL_MEMCPY(tmp, &entry->u.Open.open_owner_id,
        sizeof(entry->u.Open.open_owner_id));
    tmp += sizeof(entry->u.Open.open_owner_id);
    UPDOWNCALL_MEMCPY(tmp, &entry->u.Open.mode, sizeof(DWORD));
    tmp += sizeof(DWORD);
    UPDOWNCALL_MEMCPY(tmp, &entry->u.Open.srv_open, sizeof(HANDLE));
    tmp += sizeof(HANDLE);
    UPDOWNCALL_MEMCPY(tmp, &entry->u.Open.fobx, sizeof(HANDLE));
    tmp += sizeof(HANDLE);
    status = marshall_unicode_filename_as_utf8(&tmp, &entry->u.Open.symlink);
    if (status) goto out;

    if (entry->u.Open.EaMdl) {
        status = nfs41_MapLockedPagesInNfsDaemonAddressSpace(
            &entry->u.Open.EaBuffer,
            entry->u.Open.EaMdl,
            MmCached,
            NormalPagePriority|MdlMappingNoExecute);
        if (status != STATUS_SUCCESS) {
            print_error("marshal_nfs41_open: "
                "nfs41_MapLockedPagesInNfsDaemonAddressSpace() failed, "
                "status=0x%lx\n",
                (long)status);
            goto out;
        }
    }
    else {
        entry->u.Open.EaBuffer = NULL;
    }
    UPDOWNCALL_MEMCPY(tmp, &entry->u.Open.EaBuffer, sizeof(HANDLE));
    tmp += sizeof(HANDLE);

    *len = (ULONG)(tmp - buf);
    if (*len != header_len) {
        DbgP("marshal_nfs41_open: *len(=%ld) != header_len(=%ld)\n",
            (long)*len, (long)header_len);
        status = STATUS_INSUFFICIENT_RESOURCES;
        goto out;
    }

#ifdef DEBUG_MARSHAL_DETAIL
    DbgP("marshal_nfs41_open: name='%wZ' mask=0x%x access=0x%x attrs=0x%x "
         "opts=0x%x dispo=0x%x open_owner_id=0x%x mode=0%o "
         "srv_open=0x%p ea=0x%p\n",
         entry->filename, entry->u.Open.access_mask,
         entry->u.Open.access_mode, entry->u.Open.attrs, entry->u.Open.copts,
         entry->u.Open.disp, entry->u.Open.open_owner_id, entry->u.Open.mode,
         entry->u.Open.srv_open, entry->u.Open.EaBuffer);
#endif
out:
    return status;
}

NTSTATUS marshal_nfs41_collapse_open(
    nfs41_updowncall_entry *entry,
    unsigned char *buf,
    ULONG buf_len,
    ULONG *len)
{
    NTSTATUS status;
    ULONG header_len;
    unsigned char *tmp = buf;

    status = marshal_nfs41_header(entry, tmp, buf_len, len);
    if (status)
        return status;
    tmp += *len;

    header_len = *len + 2 * sizeof(HANDLE);
    if (header_len > buf_len)
        return STATUS_INSUFFICIENT_RESOURCES;

    UPDOWNCALL_MEMCPY(tmp, &entry->u.CollapseOpen.srv_open, sizeof(HANDLE));
    tmp += sizeof(HANDLE);
    UPDOWNCALL_MEMCPY(tmp, &entry->u.CollapseOpen.fobx, sizeof(HANDLE));
    tmp += sizeof(HANDLE);

    *len = (ULONG)(tmp - buf);
    return STATUS_SUCCESS;
}

NTSTATUS marshal_nfs41_cleanup_fobx(
    nfs41_updowncall_entry *entry,
    unsigned char *buf,
    ULONG buf_len,
    ULONG *len)
{
    NTSTATUS status;
    ULONG header_len;
    unsigned char *tmp = buf;

    status = marshal_nfs41_header(entry, tmp, buf_len, len);
    if (status)
        return status;
    tmp += *len;

    header_len = *len + 2 * sizeof(HANDLE);
    if (header_len > buf_len)
        return STATUS_INSUFFICIENT_RESOURCES;

    UPDOWNCALL_MEMCPY(tmp, &entry->u.CleanupFobx.srv_open, sizeof(HANDLE));
    tmp += sizeof(HANDLE);
    UPDOWNCALL_MEMCPY(tmp, &entry->u.CleanupFobx.fobx, sizeof(HANDLE));
    tmp += sizeof(HANDLE);

    *len = (ULONG)(tmp - buf);
    return STATUS_SUCCESS;
}

NTSTATUS marshal_nfs41_close(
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

    header_len = *len + sizeof(BOOLEAN) + sizeof(HANDLE);
    if (entry->u.Close.remove)
        header_len += unicode_filename_length_as_utf8(entry->filename) +
            sizeof(BOOLEAN);

    if (header_len > buf_len) {
        DbgP("marshal_nfs41_close: "
            "upcall buffer too small: header_len(=%ld) > buf_len(=%ld)\n",
            (long)header_len, (long)buf_len);
        status = STATUS_INSUFFICIENT_RESOURCES;
        goto out;
    }
    UPDOWNCALL_MEMCPY(tmp, &entry->u.Close.remove, sizeof(BOOLEAN));
    tmp += sizeof(BOOLEAN);
    UPDOWNCALL_MEMCPY(tmp, &entry->u.Close.srv_open, sizeof(HANDLE));
    tmp += sizeof(HANDLE);
    if (entry->u.Close.remove) {
        status = marshall_unicode_filename_as_utf8(&tmp, entry->filename);
        if (status) goto out;
        UPDOWNCALL_MEMCPY(tmp, &entry->u.Close.renamed, sizeof(BOOLEAN));
        tmp += sizeof(BOOLEAN);
    }

    *len = (ULONG)(tmp - buf);
    if (*len != header_len) {
        DbgP("marshal_nfs41_close: *len(=%ld) != header_len(=%ld)\n",
            (long)*len, (long)header_len);
        status = STATUS_INSUFFICIENT_RESOURCES;
        goto out;
    }

#ifdef DEBUG_MARSHAL_DETAIL
    DbgP("marshal_nfs41_close: name='%wZ' remove=%d srv_open=0x%p renamed=%d\n",
        entry->filename->Length?entry->filename:&SLASH,
        entry->u.Close.remove, entry->u.Close.srv_open, entry->u.Close.renamed);
#endif
out:
    return status;
}

NTSTATUS unmarshal_nfs41_open(
    nfs41_updowncall_entry *cur,
    const unsigned char *restrict *restrict buf)
{
    NTSTATUS status = STATUS_SUCCESS;

    if (cur->u.Open.EaBuffer) {
        (void)nfs41_UnmapLockedKernelPagesInNfsDaemonAddressSpace(
            cur->u.Open.EaBuffer, cur->u.Open.EaMdl);
        cur->u.Open.EaBuffer = NULL;
    }

    UPDOWNCALL_MEMCPY(&cur->u.Open.binfo, *buf, sizeof(FILE_BASIC_INFORMATION));
    *buf += sizeof(FILE_BASIC_INFORMATION);
    UPDOWNCALL_MEMCPY(&cur->u.Open.sinfo, *buf, sizeof(FILE_STANDARD_INFORMATION));
    *buf += sizeof(FILE_STANDARD_INFORMATION);
    UPDOWNCALL_MEMCPY(&cur->u.Open.fileid, *buf, sizeof(ULONGLONG));
    *buf += sizeof(ULONGLONG);
    UPDOWNCALL_MEMCPY(&cur->u.Open.fsid_major, *buf, sizeof(ULONGLONG));
    *buf += sizeof(ULONGLONG);
    UPDOWNCALL_MEMCPY(&cur->u.Open.fsid_minor, *buf, sizeof(ULONGLONG));
    *buf += sizeof(ULONGLONG);
    UPDOWNCALL_MEMCPY(&cur->open_state, *buf, sizeof(HANDLE));
    *buf += sizeof(HANDLE);
    UPDOWNCALL_MEMCPY(&cur->u.Open.mode, *buf, sizeof(DWORD));
    *buf += sizeof(DWORD);
#ifdef NFS41_DRIVER_FEATURE_LOCAL_UIDGID_IN_NFSV3ATTRIBUTES
    UPDOWNCALL_MEMCPY(&cur->u.Open.local_uid, *buf, sizeof(DWORD));
    *buf += sizeof(DWORD);
    UPDOWNCALL_MEMCPY(&cur->u.Open.local_gid, *buf, sizeof(DWORD));
    *buf += sizeof(DWORD);
#endif /* NFS41_DRIVER_FEATURE_LOCAL_UIDGID_IN_NFSV3ATTRIBUTES */
    UPDOWNCALL_MEMCPY(&cur->changeattr, *buf, sizeof(cur->changeattr));
    *buf += sizeof(cur->changeattr);
    UPDOWNCALL_MEMCPY(&cur->u.Open.want_deleg, *buf, sizeof(DWORD));
    *buf += sizeof(DWORD);
    UPDOWNCALL_MEMCPY(&cur->u.Open.deleg_type, *buf, sizeof(DWORD));
    *buf += sizeof(DWORD);
    if (cur->errno == ERROR_REPARSE) {
        UPDOWNCALL_MEMCPY(&cur->u.Open.symlink_embedded, *buf, sizeof(BOOLEAN));
        *buf += sizeof(BOOLEAN);
        BYTE tmp_symlinktarget_type;
        UPDOWNCALL_MEMCPY(&tmp_symlinktarget_type, *buf, sizeof(BYTE));
        cur->u.Open.symlinktarget_type = tmp_symlinktarget_type;
        *buf += sizeof(BYTE);
        UPDOWNCALL_MEMCPY(&cur->u.Open.symlink.Length, *buf,
            sizeof(USHORT));
        *buf += sizeof(USHORT);
        cur->u.Open.symlink.MaximumLength =
            cur->u.Open.symlink.Length+sizeof(wchar_t);
        cur->u.Open.symlink.Buffer = RxAllocatePoolWithTag(NonPagedPoolNx,
            cur->u.Open.symlink.MaximumLength, NFS41_MM_POOLTAG);
        if (cur->u.Open.symlink.Buffer == NULL) {
            print_error("unmarshal_nfs41_open: "
                "cannot allocate cur->u.Open.symlink.MaximumLength=%ld bytes "
                "for cur->u.Open.symlink.Buffer\n",
                (long)cur->u.Open.symlink.MaximumLength);
            cur->status = STATUS_INSUFFICIENT_RESOURCES;
            status = STATUS_INSUFFICIENT_RESOURCES;
            goto out;
        }
        UPDOWNCALL_MEMCPY(cur->u.Open.symlink.Buffer, *buf,
            cur->u.Open.symlink.Length);
        *buf += cur->u.Open.symlink.Length;
        cur->u.Open.symlink.Buffer[cur->u.Open.symlink.Length/sizeof(wchar_t)] =
            L'\0';
#ifdef DEBUG_MARSHAL_DETAIL
        DbgP("unmarshal_nfs41_open: ERROR_REPARSE -> '%wZ'\n", &cur->u.Open.symlink);
#endif
    }
#ifdef DEBUG_MARSHAL_DETAIL
    DbgP("unmarshal_nfs41_open: "
        "open_state 0x%p fileid=0x%llx fsid=(0x%llx.0x%llx) mode 0%o "
#ifdef NFS41_DRIVER_FEATURE_LOCAL_UIDGID_IN_NFSV3ATTRIBUTES
        "local_uid=%lu local_gid=%lu "
#endif /* NFS41_DRIVER_FEATURE_LOCAL_UIDGID_IN_NFSV3ATTRIBUTES */
        "changeattr=%llu "
        "want_deleg=0x%lx deleg_type=%lu\n",
        cur->open_state, cur->u.Open.fileid,
        cur->u.Open.fsid_major, cur->u.Open.fsid_minor,
        cur->u.Open.mode,
#ifdef NFS41_DRIVER_FEATURE_LOCAL_UIDGID_IN_NFSV3ATTRIBUTES
        (unsigned long)cur->u.Open.local_uid,
        (unsigned long)cur->u.Open.local_gid,
#endif /* NFS41_DRIVER_FEATURE_LOCAL_UIDGID_IN_NFSV3ATTRIBUTES */
        cur->changeattr,
        (unsigned long)cur->u.Open.want_deleg,
        (unsigned long)cur->u.Open.deleg_type);
#endif /* DEBUG_MARSHAL_DETAIL */
out:
    return status;
}

NTSTATUS nfs41_AreFilesAliased(
    PFCB a,
    PFCB b)
{
    __notnull PNFS41_FCB nfs41_fcb_a = NFS41GetFcbExtension(a);
    __notnull PNFS41_FCB nfs41_fcb_b = NFS41GetFcbExtension(b);

    if ((nfs41_fcb_a->fileid == nfs41_fcb_b->fileid) &&
        (nfs41_fcb_a->fsid_major == nfs41_fcb_b->fsid_major) &&
        (nfs41_fcb_a->fsid_minor == nfs41_fcb_b->fsid_minor)) {

#ifdef DEBUG_AREFILESALIASED
        DbgP("nfs41_AreFilesAliased: "
            "a=0x%p b=0x%p aliases, fileid=0x%llx "
            "fsid_major=0x%llx fsid_minor=0x%llx\n",
            (void *)a, (void *)b,
            (long long)nfs41_fcb_a->fileid,
            (long long)nfs41_fcb_a->fsid_major,
            (long long)nfs41_fcb_a->fsid_minor);
#endif /* DEBUG_AREFILESALIASED */
        return STATUS_MORE_PROCESSING_REQUIRED;
    }
    else {
#ifdef DEBUG_AREFILESALIASED
        DbgP("nfs41_AreFilesAliased: "
            "a=0x%p b=0x%p NOT aliases, "
            "a=(fileid=0x%llx fsid_major=0x%llx fsid_minor=0x%llx) "
            "b=(fileid=0x%llx fsid_major=0x%llx fsid_minor=0x%llx)\n",
            (void *)a, (void *)b,
            (long long)nfs41_fcb_a->fileid,
            (long long)nfs41_fcb_a->fsid_major,
            (long long)nfs41_fcb_a->fsid_minor,
            (long long)nfs41_fcb_b->fileid,
            (long long)nfs41_fcb_b->fsid_major,
            (long long)nfs41_fcb_b->fsid_minor);
#endif /* DEBUG_AREFILESALIASED */
        return STATUS_SUCCESS;
    }
}

static BOOLEAN isDataAccess(
    ACCESS_MASK mask)
{
    if (mask & (FILE_READ_DATA | FILE_WRITE_DATA | FILE_APPEND_DATA))
        return TRUE;
    return FALSE;
}

static BOOLEAN isOpen2Create(
    ULONG disposition)
{
    if (disposition == FILE_CREATE || disposition == FILE_OPEN_IF ||
            disposition == FILE_OVERWRITE_IF || disposition == FILE_SUPERSEDE)
        return TRUE;
    return FALSE;
}

static BOOLEAN isWriteOnlyDesiredAccess(PNT_CREATE_PARAMETERS params)
{
    if (((params->DesiredAccess & (FILE_EXECUTE|FILE_READ_DATA)) == 0) &&
        ((params->DesiredAccess & (FILE_WRITE_DATA|FILE_APPEND_DATA)) != 0)) {
        return TRUE;
    }
    return FALSE;
}

static BOOLEAN isAttributeOnlyDesiredAccess(PNT_CREATE_PARAMETERS params)
{
    if ((params->DesiredAccess &
        ~(FILE_READ_ATTRIBUTES|FILE_WRITE_ATTRIBUTES|SYNCHRONIZE)) == 0) {
        return TRUE;
    }
    return FALSE;
}

static BOOLEAN areOpenParamsValid(NT_CREATE_PARAMETERS *params)
{
    /* from ms-fsa page 52 */
    if ((params->CreateOptions & FILE_DELETE_ON_CLOSE) &&
            !(params->DesiredAccess & DELETE))
        return FALSE;
    if ((params->CreateOptions & FILE_DIRECTORY_FILE) &&
            (params->Disposition == FILE_SUPERSEDE ||
                params->Disposition == FILE_OVERWRITE ||
                params->Disposition == FILE_OVERWRITE_IF))
        return FALSE;
    if ((params->CreateOptions & FILE_NO_INTERMEDIATE_BUFFERING) &&
            (params->DesiredAccess & FILE_APPEND_DATA) &&
            !(params->DesiredAccess & FILE_WRITE_DATA))
        return FALSE;
    /* from ms-fsa 3.1.5.1.1 page 56 */
    if ((params->CreateOptions & FILE_DIRECTORY_FILE) &&
            (params->FileAttributes & FILE_ATTRIBUTE_TEMPORARY))
        return FALSE;
    return TRUE;
}

static BOOLEAN isFileNameTheVolumeMountPoint(PUNICODE_STRING fileName,
    PNFS41_V_NET_ROOT_EXTENSION pVNetRootContext) {
    /* Check whether this is the mount point for this volume */
    if ((fileName->Length == pVNetRootContext->MntPt.Length) &&
        (wmemcmp(fileName->Buffer,
            pVNetRootContext->MntPt.Buffer,
            (pVNetRootContext->MntPt.Length/sizeof(wchar_t))) == 0)) {
        return TRUE;
    }
    return FALSE;
}

NTSTATUS map_open_errors(
    DWORD status,
    USHORT len)
{
    switch (status) {
    case NO_ERROR:                      return STATUS_SUCCESS;
    case ERROR_ACCESS_DENIED:
        if (len > 0)                    return STATUS_ACCESS_DENIED;
        else                            return STATUS_SUCCESS;
    case ERROR_INVALID_REPARSE_DATA:
    case ERROR_INVALID_NAME:            return STATUS_OBJECT_NAME_INVALID;
    case ERROR_FILE_EXISTS:             return STATUS_OBJECT_NAME_COLLISION;
    case ERROR_FILE_INVALID:            return STATUS_FILE_INVALID;
    case ERROR_FILE_NOT_FOUND:          return STATUS_OBJECT_NAME_NOT_FOUND;
    case ERROR_FILENAME_EXCED_RANGE:    return STATUS_NAME_TOO_LONG;
    case ERROR_NETWORK_ACCESS_DENIED:   return STATUS_NETWORK_ACCESS_DENIED;
    case ERROR_PATH_NOT_FOUND:          return STATUS_OBJECT_PATH_NOT_FOUND;
    case ERROR_BAD_NETPATH:             return STATUS_BAD_NETWORK_PATH;
    case ERROR_SHARING_VIOLATION:       return STATUS_SHARING_VIOLATION;
    case ERROR_REPARSE:                 return STATUS_REPARSE;
    case ERROR_TOO_MANY_LINKS:          return STATUS_TOO_MANY_LINKS;
    case ERROR_INVALID_PARAMETER:       return STATUS_INVALID_PARAMETER;
    case ERROR_NOT_SUPPORTED:           return STATUS_NOT_SUPPORTED;
    /* See |handle_open()| for |ERROR_DIRECTORY| */
    case ERROR_DIRECTORY:               return STATUS_NOT_A_DIRECTORY;
    /* See |handle_open()| for |ERROR_DIRECTORY_NOT_SUPPORTED| */
    case ERROR_DIRECTORY_NOT_SUPPORTED: return STATUS_FILE_IS_A_DIRECTORY;
    case ERROR_BAD_FILE_TYPE:           return STATUS_BAD_FILE_TYPE;
    case ERROR_DISK_FULL:               return STATUS_DISK_FULL;
    case ERROR_DISK_QUOTA_EXCEEDED:     return STATUS_DISK_QUOTA_EXCEEDED;
    case ERROR_FILE_TOO_LARGE:          return STATUS_FILE_TOO_LARGE;
    case ERROR_INTERNAL_ERROR:          return STATUS_INTERNAL_ERROR;
    default:
        print_error("[ERROR] nfs41_Create: upcall returned ERROR_0x%lx "
            "returning STATUS_INSUFFICIENT_RESOURCES\n",
            (long)status);
    case ERROR_OUTOFMEMORY:             return STATUS_INSUFFICIENT_RESOURCES;
    }
}

static DWORD map_disposition_to_create_retval(
    DWORD disposition,
    DWORD errno)
{
    switch(disposition) {
    case FILE_SUPERSEDE:
        if (errno == ERROR_FILE_NOT_FOUND)  return FILE_CREATED;
        else                                return FILE_SUPERSEDED;
    case FILE_CREATE:                       return FILE_CREATED;
    case FILE_OPEN:                         return FILE_OPENED;
    case FILE_OPEN_IF:
        if (errno == ERROR_FILE_NOT_FOUND)  return FILE_CREATED;
        else                                return FILE_OPENED;
    case FILE_OVERWRITE:                    return FILE_OVERWRITTEN;
    case FILE_OVERWRITE_IF:
        if (errno == ERROR_FILE_NOT_FOUND)  return FILE_CREATED;
        else                                return FILE_OVERWRITTEN;
    default:
        print_error("unknown disposition %d\n", disposition);
        return FILE_OPENED;
    }
}

static BOOLEAN create_should_pass_ea(
    IN PFILE_FULL_EA_INFORMATION ea,
    IN ULONG disposition)
{
    /* don't pass cygwin EAs */
    if (AnsiStrEq(&NfsV3Attributes, ea->EaName, ea->EaNameLength)
        || AnsiStrEq(&NfsActOnLink, ea->EaName, ea->EaNameLength)
        || AnsiStrEq(&NfsSymlinkTargetName, ea->EaName, ea->EaNameLength))
        return FALSE;
    /* only set EAs on file creation */
    return disposition == FILE_SUPERSEDE || disposition == FILE_CREATE
        || disposition == FILE_OPEN_IF || disposition == FILE_OVERWRITE
        || disposition == FILE_OVERWRITE_IF;
}

NTSTATUS check_nfs41_create_args(
    IN PRX_CONTEXT RxContext)
{
    NTSTATUS status = STATUS_SUCCESS;
    PNT_CREATE_PARAMETERS params = &RxContext->Create.NtCreateParameters;
    __notnull PMRX_SRV_OPEN SrvOpen = RxContext->pRelevantSrvOpen;
    __notnull PNFS41_V_NET_ROOT_EXTENSION pVNetRootContext =
        NFS41GetVNetRootExtension(SrvOpen->pVNetRoot);
    __notnull NFS41_FILE_FS_ATTRIBUTE_INFORMATION *FsAttrs =
        &pVNetRootContext->FsAttrs;
    __notnull PNFS41_NETROOT_EXTENSION pNetRootContext =
        NFS41GetNetRootExtension(SrvOpen->pVNetRoot->pNetRoot);
    __notnull PMRX_FCB Fcb = RxContext->pFcb;
    __notnull PNFS41_FCB nfs41_fcb = NFS41GetFcbExtension(Fcb);
    PFILE_FULL_EA_INFORMATION ea = (PFILE_FULL_EA_INFORMATION)
        RxContext->CurrentIrp->AssociatedIrp.SystemBuffer;

    if (Fcb->pNetRoot->Type != NET_ROOT_DISK &&
            Fcb->pNetRoot->Type != NET_ROOT_WILD) {
        print_error("nfs41_Create: Unsupported NetRoot Type %u\n",
            Fcb->pNetRoot->Type);
        status = STATUS_NOT_SUPPORTED;
        goto out;
    }

    if (FlagOn(Fcb->FcbState, FCB_STATE_PAGING_FILE)) {
#ifdef NFS41_DRIVER_HACK_ENABLE_PAGEFILE_SUPPORT
        DbgP("nfs41_Create: FCB_STATE_PAGING_FILE set\n");
#else
        print_error("nfs41_Create: FCB_STATE_PAGING_FILE not implemented\n");
        status = STATUS_NOT_IMPLEMENTED;
        goto out;
#endif /* NFS41_DRIVER_HACK_ENABLE_PAGEFILE_SUPPORT */
    }

    if (!pNetRootContext->mounts_init) {
        print_error("nfs41_Create: No valid session established\n");
        status = STATUS_INSUFFICIENT_RESOURCES;
        goto out;
    }

    if (pVNetRootContext->read_only &&
            (params->DesiredAccess & (FILE_WRITE_DATA | FILE_APPEND_DATA))) {
        status = STATUS_MEDIA_WRITE_PROTECTED;
        goto out;
    }

    /* if FCB was marked for deletion and opened multiple times, as soon
     * as first close happen, FCB transitions into delete_pending state
     * no more opens allowed
     */
    if (Fcb->OpenCount && nfs41_fcb->DeletePending) {
        status = STATUS_DELETE_PENDING;
        goto out;
    }

    /* ms-fsa: 3.1.5.1.2.1 page 68 */
    if (Fcb->OpenCount && nfs41_fcb->StandardInfo.DeletePending &&
            !(params->ShareAccess & FILE_SHARE_DELETE) &&
                (params->DesiredAccess & (FILE_EXECUTE | FILE_READ_DATA |
                    FILE_WRITE_DATA | FILE_APPEND_DATA))) {
        status = STATUS_SHARING_VIOLATION;
        goto out;
    }

    /* rdbss seems miss this sharing_violation check */
    if (Fcb->OpenCount && params->Disposition == FILE_SUPERSEDE) {
        if ((!RxContext->CurrentIrpSp->FileObject->SharedRead &&
                (params->DesiredAccess & FILE_READ_DATA)) ||
            ((!RxContext->CurrentIrpSp->FileObject->SharedWrite &&
                (params->DesiredAccess & (FILE_WRITE_DATA | FILE_APPEND_DATA |
                    FILE_WRITE_ATTRIBUTES))) ||
            (!RxContext->CurrentIrpSp->FileObject->SharedDelete &&
                (params->DesiredAccess & DELETE)))) {
            status = STATUS_SHARING_VIOLATION;
            goto out;
        }
    }
    if (isFilenameTooLong(SrvOpen->pAlreadyPrefixedName, pVNetRootContext)) {
        status = STATUS_OBJECT_NAME_INVALID;
        goto out;
    }

    /* We do not support oplocks (yet) */
    if (params->CreateOptions & FILE_OPEN_REQUIRING_OPLOCK) {
        status = STATUS_INVALID_PARAMETER;
        goto out;
    }

    if (!areOpenParamsValid(params)) {
        status = STATUS_INVALID_PARAMETER;
        goto out;
    }

    /* from ms-fsa 3.1.5.1.1 page 56 */
    if ((params->CreateOptions & FILE_DELETE_ON_CLOSE) &&
            (params->FileAttributes & FILE_ATTRIBUTE_READONLY)) {
        status = STATUS_CANNOT_DELETE;
        goto out;
    }

    if (ea) {
        /* ignore cygwin EAs when checking support and access */
        if (!AnsiStrEq(&NfsV3Attributes, ea->EaName, ea->EaNameLength) &&
            !AnsiStrEq(&NfsActOnLink, ea->EaName, ea->EaNameLength) &&
            !AnsiStrEq(&NfsSymlinkTargetName, ea->EaName, ea->EaNameLength)) {
            if (!(FsAttrs->FileSystemAttributes & FILE_SUPPORTS_EXTENDED_ATTRIBUTES)) {
                status = STATUS_EAS_NOT_SUPPORTED;
                goto out;
            }
        }
    } else if (RxContext->CurrentIrpSp->Parameters.Create.EaLength) {
        status = STATUS_INVALID_PARAMETER;
        goto out;
    }

out:
    return status;
}

NTSTATUS nfs41_createnetfobx(
    PRX_CONTEXT  RxContext,
    PMRX_SRV_OPEN SrvOpen)
{
    NTSTATUS status = STATUS_SUCCESS;

    RxContext->pFobx = RxCreateNetFobx(RxContext, SrvOpen);
    if (RxContext->pFobx == NULL) {
        status = STATUS_INSUFFICIENT_RESOURCES;
        goto out;
    }

out:
    return status;
}

void nfs41_set_fileobject_flags(
    PNT_CREATE_PARAMETERS params,
    PNFS41_V_NET_ROOT_EXTENSION pVNetRootContext,
    PFILE_OBJECT fo)
{
    if ((params->CreateOptions & FILE_WRITE_THROUGH) ||
        pVNetRootContext->write_thru) {
        fo->Flags |= FO_WRITE_THROUGH;
    }
    else {
        fo->Flags &= ~FO_WRITE_THROUGH;
    }

    if ((params->CreateOptions & FILE_NO_INTERMEDIATE_BUFFERING) ||
        pVNetRootContext->nocache) {
        fo->Flags |= FO_NO_INTERMEDIATE_BUFFERING;
    }
    else {
        fo->Flags &= ~FO_NO_INTERMEDIATE_BUFFERING;
    }

    if ((fo->Flags &
        (FO_WRITE_THROUGH|FO_NO_INTERMEDIATE_BUFFERING)) == 0) {
        fo->Flags |= FO_CACHE_SUPPORTED;
#ifdef DEBUG_OPEN
        DbgP("nfs41_set_fileobject_flags: set FO_CACHE_SUPPORTED\n");
#endif /* DEBUG_OPEN */
    }
    else {
        fo->Flags &= ~FO_CACHE_SUPPORTED;
    }
}

NTSTATUS nfs41_Create(
    IN OUT PRX_CONTEXT RxContext)
{
    PNFS41_DEVICE_EXTENSION restrict DevExt =
        NFS41GetDeviceExtensionFromRxContext(RxContext);
    NTSTATUS status = STATUS_INSUFFICIENT_RESOURCES;
    nfs41_updowncall_entry *entry = NULL;
    PNT_CREATE_PARAMETERS params = &RxContext->Create.NtCreateParameters;
    PFILE_FULL_EA_INFORMATION ea = (PFILE_FULL_EA_INFORMATION)
        RxContext->CurrentIrp->AssociatedIrp.SystemBuffer;
    __notnull PMRX_SRV_OPEN SrvOpen = RxContext->pRelevantSrvOpen;
    __notnull PNFS41_SRV_OPEN nfs41_srvopen = NFS41GetSrvOpenExtension(SrvOpen);
    __notnull PNFS41_V_NET_ROOT_EXTENSION pVNetRootContext =
        NFS41GetVNetRootExtension(SrvOpen->pVNetRoot);
    __notnull PNFS41_NETROOT_EXTENSION pNetRootContext =
        NFS41GetNetRootExtension(SrvOpen->pVNetRoot->pNetRoot);
    __notnull PMRX_FCB Fcb = RxContext->pFcb;
    __notnull PNFS41_FCB nfs41_fcb = NFS41GetFcbExtension(Fcb);
    PNFS41_FOBX nfs41_fobx = NULL;
    BOOLEAN oldDeletePending = nfs41_fcb->StandardInfo.DeletePending;
#ifdef ENABLE_TIMINGS
    LARGE_INTEGER t1, t2;
    t1 = KeQueryPerformanceCounter(NULL);
#endif

    ASSERT( NodeType(SrvOpen) == RDBSS_NTC_SRVOPEN );

#ifdef DEBUG_OPEN
    DbgEn();
    print_debug_header(RxContext);
    print_nt_create_params(1, RxContext->Create.NtCreateParameters);
    // if (ea) print_ea_info(ea);
#endif
    FsRtlEnterFileSystem();

    status = check_nfs41_create_args(RxContext);
    if (status) goto out;

    nfs41_srvopen->write_only = isWriteOnlyDesiredAccess(params);

    if (nfs41_fcb->initialised == FALSE) {
        nfs41_fcb->initialised = TRUE;
        ExInitializeFastMutex(&nfs41_fcb->aclcache.lock);
    }

    if (nfs41_srvopen->sec_ctx.ClientToken == NULL) {
        status = nfs41_get_sec_ctx(SecurityImpersonation,
            &nfs41_srvopen->sec_ctx);
        if (status) {
            DbgP("nfs41_Create: nfs41_get_sec_ctx() failed, status=0x%lx\n",
                (long)status);
            goto out;
        }
    }

    if (nfs41_srvopen->initialised == FALSE) {
        nfs41_srvopen->initialised = TRUE;
#ifdef WINBUG_NO_COLLAPSE_IF_PRIMARYGROUPS_DIFFER
        /* PrimaryGroup SID used for opening this NFS handle */
        nfs41_srvopen->open_pg_sid = (PSID)&nfs41_srvopen->open_pg_sidbuff[0];

        /*
         * Store PrimaryGroup SID used to create the |SRV_OPEN|
         *
         * This is used to test whether the PrimaryGroup of a
         * collapsing request is the same as this SID, and reject
         * the collapsing request if the groups do not match,
         * to avoid that a |SRV_OPEN| with the wrong group is reused.
         */
        if (!get_primarygroup_id(nfs41_srvopen->open_pg_sid)) {
            DbgP("nfs41_Create: get_primarygroup_id() failed\n");
            status = STATUS_INSUFFICIENT_RESOURCES;
            goto out;
        }
#endif /* WINBUG_NO_COLLAPSE_IF_PRIMARYGROUPS_DIFFER */
    }

#ifdef NFS41_DRIVER_ECP_SUPPORT
#ifdef DEBUG_EXTENDEDCREATEPARAMETERS
    debug_printirpecps(RxContext->CurrentIrp);
#endif /* DEBUG_EXTENDEDCREATEPARAMETERS */

    PQUERY_ON_CREATE_ECP_CONTEXT qocec =
        get_queryoncreateecpcontext(RxContext->CurrentIrp);
    if (qocec) {
#ifdef DEBUG_EXTENDEDCREATEPARAMETERS
        DbgP("nfs41_Create: "
            "QUERY_ON_CREATE_ECP_CONTEXT.RequestedClasses=0x%lx\n",
            qocec->RequestedClasses);
#endif /* DEBUG_EXTENDEDCREATEPARAMETERS */
    }
#endif /* NFS41_DRIVER_ECP_SUPPORT */

#ifdef NFS41_DRIVER_ALLOW_CREATEFILE_ACLS
    ULONG SdLength = RxContext->Create.SdLength;
    PSECURITY_DESCRIPTOR SdBuffer;
    if (SdLength &&
        params->SecurityContext &&
        params->SecurityContext->AccessState) {
        SdBuffer = params->SecurityContext->AccessState->SecurityDescriptor;
    }
    else {
        SdBuffer = NULL;
    }

#ifdef DEBUG_ACL_SET
    DbgP("nfs41_Create: "
        "SecurityDescriptor=0x%p, len=%lu\n",
        SdBuffer, SdLength);
#endif /* DEBUG_ACL_SET */
#endif /* NFS41_DRIVER_ALLOW_CREATEFILE_ACLS */

    /*
     * Create |RxContext->pFobx| before upcall so we can pass the pointer
     * to the daemon.
     * |RxCollapseOrCreateSrvOpen()| will cleanup the FOBX on |nfs41_Create()|
     * failure
     */
    status = nfs41_createnetfobx(RxContext, SrvOpen);
    if (status)
        goto out;
#ifdef DEBUG_OPEN
    DbgP("nfs41_Create: created RxContext->pFobx=0x%p\n",
        RxContext->pFobx);
#endif /* DEBUG_OPEN */
    nfs41_fobx = NFS41GetFobxExtension(RxContext->pFobx);

    status = nfs41_UpcallCreate(DevExt,
        NFS41_SYSOP_OPEN, &nfs41_srvopen->sec_ctx,
        pVNetRootContext->session, INVALID_HANDLE_VALUE,
        pNetRootContext->nfs41d_version,
        SrvOpen->pAlreadyPrefixedName,
        &entry);
    if (status) goto out;

    entry->u.Open.is_caseinsensitive_volume = TRISTATE_BOOL_NOT_SET;
    ULONG fsattrs = pVNetRootContext->FsAttrs.FileSystemAttributes;
    /*
     * Only set |entry->u.Open.is_caseinsensitive_volume| to |TRUE|/|FALSE|
     * if we got any attributes from the superblock yet...
     */
    if (fsattrs) {
        if (fsattrs & FILE_CASE_SENSITIVE_SEARCH)
            entry->u.Open.is_caseinsensitive_volume = TRISTATE_BOOL_FALSE;
        else
            entry->u.Open.is_caseinsensitive_volume = TRISTATE_BOOL_TRUE;
    }

    /* Check whether this is the mount point for this volume */
    entry->u.Open.isvolumemntpt =
        isFileNameTheVolumeMountPoint(SrvOpen->pAlreadyPrefixedName,
            pVNetRootContext);

    entry->u.Open.access_mask = params->DesiredAccess;
    entry->u.Open.access_mode = params->ShareAccess;
    entry->u.Open.attrs = params->FileAttributes;
    if (!(params->CreateOptions & FILE_DIRECTORY_FILE))
        entry->u.Open.attrs |= FILE_ATTRIBUTE_ARCHIVE;
    entry->u.Open.disp = params->Disposition;
    entry->u.Open.copts = params->CreateOptions;
#ifdef NFS41_DRIVER_ALLOW_CREATEFILE_ACLS
    entry->u.Open.SdLength = SdLength;
    entry->u.Open.SdBuffer = SdBuffer;
#endif /* NFS41_DRIVER_ALLOW_CREATEFILE_ACLS */
    entry->u.Open.srv_open = SrvOpen;
    entry->u.Open.fobx = RxContext->pFobx;
    /* treat the NfsActOnLink ea as FILE_OPEN_REPARSE_POINT */
    if ((ea && AnsiStrEq(&NfsActOnLink, ea->EaName, ea->EaNameLength)) ||
            (entry->u.Open.access_mask & DELETE))
        entry->u.Open.copts |= FILE_OPEN_REPARSE_POINT;
    if (isDataAccess(params->DesiredAccess) || isOpen2Create(params->Disposition))
        entry->u.Open.open_owner_id = InterlockedIncrement(&DevExt->open_owner_id);
    // if we are creating a file check if nfsv3attributes were passed in
    if (params->Disposition != FILE_OPEN && params->Disposition != FILE_OVERWRITE) {
        bool is_dir;
        bool use_nfsv3attrsea_mode;

        is_dir = (params->CreateOptions & FILE_DIRECTORY_FILE)?true:false;

        /* Get default mode */
        if (is_dir) {
            entry->u.Open.mode = pVNetRootContext->dir_createmode.mode;
        }
        else {
            entry->u.Open.mode = pVNetRootContext->file_createmode.mode;
        }

        /* Prefer mode from NfsV3Attributes ? */
        use_nfsv3attrsea_mode = (is_dir?
            pVNetRootContext->dir_createmode.use_nfsv3attrsea_mode:
            pVNetRootContext->file_createmode.use_nfsv3attrsea_mode);

        /* Use mode from NfsV3Attributes */
        if (use_nfsv3attrsea_mode &&
            ea && AnsiStrEq(&NfsV3Attributes,
            ea->EaName, ea->EaNameLength)) {
            nfs3_attrs *attrs =
                (nfs3_attrs *)(ea->EaName + ea->EaNameLength + 1);

            entry->u.Open.mode = attrs->mode;
#ifdef DEBUG_OPEN
            DbgP("creating '%s' with EA mode 0%o\n",
                (is_dir?"dir":"file"),
                entry->u.Open.mode);
#endif
        }
        else {
#ifdef DEBUG_OPEN
            DbgP("creating '%s' with default mode 0%o\n",
                (is_dir?"dir":"file"),
                entry->u.Open.mode);
#endif
        }

        if (params->FileAttributes & FILE_ATTRIBUTE_READONLY) {
            entry->u.Open.mode &= ~0222;
            DbgP("FILE_ATTRIBUTE_READONLY set, using mode 0%o\n",
                entry->u.Open.mode);
        }
    }
    if (entry->u.Open.disp == FILE_CREATE && ea &&
            AnsiStrEq(&NfsSymlinkTargetName, ea->EaName, ea->EaNameLength)) {
        /* for a cygwin symlink, given as a unicode string */
        entry->u.Open.symlink.Buffer = (PWCH)(ea->EaName + ea->EaNameLength + 1);
        entry->u.Open.symlink.MaximumLength = entry->u.Open.symlink.Length = ea->EaValueLength;
    }
retry_on_link:
    if (ea && create_should_pass_ea(ea, params->Disposition)) {
        /* lock the extended attribute buffer for read access in user space */
        entry->u.Open.EaMdl = IoAllocateMdl(ea,
            RxContext->CurrentIrpSp->Parameters.Create.EaLength,
            FALSE, FALSE, NULL);
        if (entry->u.Open.EaMdl == NULL) {
            status = STATUS_INTERNAL_ERROR;
            goto out;
        }
#pragma warning( push )
/*
 * C28145: "The opaque MDL structure should not be modified by a
 * driver.", |MDL_MAPPING_CAN_FAIL| is the exception
 */
#pragma warning (disable : 28145)
        entry->u.Open.EaMdl->MdlFlags |= MDL_MAPPING_CAN_FAIL;
#pragma warning( pop )
        status = nfs41_ProbeAndLockKernelPages(entry->u.Open.EaMdl,
            IoModifyAccess);
        if (status) {
            DbgP("nfs41_Create: "
                "nfs41_ProbeAndLockKernelPages() failed, status=0x%lx\n",
                (long)status);
            goto out;
        }
    }
    else {
        entry->u.Open.EaMdl = NULL;
    }

    status = nfs41_UpcallWaitForReply(DevExt, entry, pVNetRootContext->timeout);

    if (status) {
        /* Timeout - |nfs41_downcall()| will free |entry|+contents */
        entry = NULL;
        goto out;
    }

    /*
     * Unlock |entry->u.Open.EaMdl| here because symlink reparse can cause
     * more upcalls (which need |u.Open.EaMdl|)
     */
    if (entry->u.Open.EaMdl) {
        (void)nfs41_UnlockKernelPages(entry->u.Open.EaMdl);
        IoFreeMdl(entry->u.Open.EaMdl);
        entry->u.Open.EaMdl = NULL;
    }

    if (entry->status == NO_ERROR && entry->errno == ERROR_REPARSE) {
        /* symbolic link handling. when attempting to open a symlink when the
         * FILE_OPEN_REPARSE_POINT flag is not set, replace the filename with
         * the symlink target's by calling RxPrepareToReparseSymbolicLink()
         * and returning STATUS_REPARSE. the object manager will attempt to
         * open the new path, and return its handle for the original open */
        PRDBSS_DEVICE_OBJECT DeviceObject = RxContext->RxDeviceObject;
        PV_NET_ROOT VNetRoot = (PV_NET_ROOT)
            RxContext->pRelevantSrvOpen->pVNetRoot;
        PUNICODE_STRING VNetRootPrefix = &VNetRoot->PrefixEntry.Prefix;
        UNICODE_STRING AbsPath;
        PCHAR buf;
        BOOLEAN ReparseRequired;

        /*
         * Allocate the string for |RxPrepareToReparseSymbolicLink()|,
         * and format an absolute path
         * "DeviceName+VNetRootName+symlink" if the symlink is
         * device-relative, or just "symlink" if the input is an NT path
         * (which starts with "\??\", see above)
         */
        AbsPath.Length = 0;
        if (entry->u.Open.symlinktarget_type ==
            NFS41_SYMLINKTARGET_FILESYSTEM_ABSOLUTE) {
            AbsPath.Length += DeviceObject->DeviceName.Length +
                VNetRootPrefix->Length;
        }
        else if (entry->u.Open.symlinktarget_type ==
            NFS41_SYMLINKTARGET_NTPATH) {
        }
        else {
            DbgP("nfs41_Create: Unknown symlinktarget_type=%d\n",
                (int)entry->u.Open.symlinktarget_type);
            status = STATUS_INVALID_PARAMETER;
            goto out;
        }
        AbsPath.Length += entry->u.Open.symlink.Length;
        AbsPath.MaximumLength = AbsPath.Length + sizeof(UNICODE_NULL);
        AbsPath.Buffer = RxAllocatePoolWithTag(NonPagedPoolNx,
            AbsPath.MaximumLength, NFS41_MM_POOLTAG);
        if (AbsPath.Buffer == NULL) {
            print_error("nfs41_Create: "
                "Cannot allocate AbsPath.MaximumLength=%ld bytes for AbsPath.Buffer\n",
                (long)AbsPath.MaximumLength);
            status = STATUS_INSUFFICIENT_RESOURCES;
            goto out;
        }

        buf = (PCHAR)AbsPath.Buffer;
        if (entry->u.Open.symlinktarget_type ==
            NFS41_SYMLINKTARGET_FILESYSTEM_ABSOLUTE) {
            (void)memcpy(buf, DeviceObject->DeviceName.Buffer,
                DeviceObject->DeviceName.Length);
            buf += DeviceObject->DeviceName.Length;
            (void)memcpy(buf, VNetRootPrefix->Buffer,
                VNetRootPrefix->Length);
            buf += VNetRootPrefix->Length;
        }

        (void)memcpy(buf, entry->u.Open.symlink.Buffer,
            entry->u.Open.symlink.Length);
        buf += entry->u.Open.symlink.Length;
        *(PWCHAR)buf = UNICODE_NULL;

        RxFreePool(entry->u.Open.symlink.Buffer);
        entry->u.Open.symlink.Buffer = NULL;

        status = RxPrepareToReparseSymbolicLink(RxContext,
            entry->u.Open.symlink_embedded, &AbsPath, TRUE, &ReparseRequired);

        DbgP("nfs41_Create: "
            "RxPrepareToReparseSymbolicLink(%u, '%wZ') returned "
            "ReparseRequired=%d, status=0x%lx, "
            "FileName is '%wZ'\n",
            entry->u.Open.symlink_embedded,
            &AbsPath,
            (int)ReparseRequired,
            (long)status,
            &RxContext->CurrentIrpSp->FileObject->FileName);

        if (!ReparseRequired) {
            /*
             * Ownership of the |AbsPath.Buffer| memory will only changed by
             * |RxPrepareToReparseSymbolicLink()| if |ReparseRequired == TRUE|,
             * otherwise we have to free it outselves
             */
            RxFreePool(AbsPath.Buffer);
            AbsPath.Buffer = NULL;
        }

        if (status == STATUS_SUCCESS) {
            /* if a reparse is not required, reopen the link itself.  this
             * happens with operations on cygwin symlinks, where the reparse
             * flag is not set */
            if (!ReparseRequired) {
                entry->u.Open.symlink.Length = 0;
                entry->u.Open.copts |= FILE_OPEN_REPARSE_POINT;
                goto retry_on_link;
            }
            status = STATUS_REPARSE;
        }
        goto out;
    }

    status = map_open_errors(entry->status,
                SrvOpen->pAlreadyPrefixedName->Length);
    if (status) {
#ifdef DEBUG_OPEN
        print_open_error(1, status);
#endif
        goto out;
    }

    /* RDBSS should have locked |Fcb| exclusive for us... */
    ASSERT(RxIsFcbAcquiredExclusive(Fcb));

    nfs41_srvopen->nfs41_open_state = entry->open_state;

    // we get attributes only for data access and file (not directories)
    if (Fcb->OpenCount == 0 ||
            (Fcb->OpenCount > 0 &&
                nfs41_fcb->changeattr != entry->changeattr)) {
        FCB_INIT_PACKET InitPacket;
        RX_FILE_TYPE StorageType = FileTypeNotYetKnown;
        (void)memcpy(&nfs41_fcb->BasicInfo, &entry->u.Open.binfo,
            sizeof(entry->u.Open.binfo));
        (void)memcpy(&nfs41_fcb->StandardInfo, &entry->u.Open.sinfo,
            sizeof(entry->u.Open.sinfo));
        nfs41_fcb->fileid = entry->u.Open.fileid;
        nfs41_fcb->fsid_major = entry->u.Open.fsid_major;
        nfs41_fcb->fsid_minor = entry->u.Open.fsid_minor;
        nfs41_fcb->mode = entry->u.Open.mode;
#ifdef NFS41_DRIVER_FEATURE_LOCAL_UIDGID_IN_NFSV3ATTRIBUTES
        nfs41_fcb->local_uid = entry->u.Open.local_uid;
        nfs41_fcb->local_gid = entry->u.Open.local_gid;
#endif /* NFS41_DRIVER_FEATURE_LOCAL_UIDGID_IN_NFSV3ATTRIBUTES */
        nfs41_fcb->changeattr = entry->changeattr;
        if (((params->CreateOptions & FILE_DELETE_ON_CLOSE) &&
                !pVNetRootContext->read_only) || oldDeletePending)
            nfs41_fcb->StandardInfo.DeletePending = TRUE;

        if (Fcb->OpenCount == 0) {
            /* Init FCB attributes */
            RxFormInitPacket(InitPacket,
                &entry->u.Open.binfo.FileAttributes,
                &entry->u.Open.sinfo.NumberOfLinks,
                &entry->u.Open.binfo.CreationTime,
                &entry->u.Open.binfo.LastAccessTime,
                &entry->u.Open.binfo.LastWriteTime,
                &entry->u.Open.binfo.ChangeTime,
                &entry->u.Open.sinfo.AllocationSize,
                &entry->u.Open.sinfo.EndOfFile,
                &entry->u.Open.sinfo.EndOfFile);

            if (entry->u.Open.sinfo.Directory)
                StorageType = FileTypeDirectory;
            else
                StorageType = FileTypeFile;

            RxFinishFcbInitialization(Fcb,
                RDBSS_STORAGE_NTC(StorageType),
                &InitPacket);
        }
        else {
#ifndef NFS41_DRIVER_HACK_DISABLE_FCB_ATTR_UPDATE_ON_OPEN
            /*
             * NFS41_DRIVER_HACK_DISABLE_FCB_ATTR_UPDATE_ON_OPEN -
             * disable updating of FCB attributes for an already
             * opened FCB
             * This is a hack for now, until we can figure out how
             * to do this correctly (best guess is not to update FCB
             * attributes if the file is opened for writing, because
             * the kernel keeps updating the FCB data. The userland
             * is not affected by this, they get all information from
             * |nfs41_fcb->BasicInfo| and |nfs41_fcb->StandardInfo|).
             *
             * Without this hack
             * $ '/cygdrive/c/Program Files/Git/cmd/git' clone ... #
             * will fail with read errors.
             *
             */
            PFCB pFcb = (PFCB)RxContext->pFcb;

            /* Update FCB attributes */
            pFcb->Attributes = entry->u.Open.binfo.FileAttributes;
            pFcb->NumberOfLinks = entry->u.Open.sinfo.NumberOfLinks;
            pFcb->CreationTime = entry->u.Open.binfo.CreationTime;
            pFcb->LastAccessTime = entry->u.Open.binfo.LastAccessTime;
            pFcb->LastWriteTime = entry->u.Open.binfo.LastWriteTime;
            pFcb->LastChangeTime = entry->u.Open.binfo.ChangeTime;
            pFcb->ActualAllocationLength =
                entry->u.Open.sinfo.AllocationSize.QuadPart;
            pFcb->Header.AllocationSize =
                entry->u.Open.sinfo.AllocationSize;
            pFcb->Header.FileSize  = entry->u.Open.sinfo.EndOfFile;
            pFcb->Header.ValidDataLength =
                entry->u.Open.sinfo.EndOfFile;
#endif /* !NFS41_DRIVER_HACK_DISABLE_FCB_ATTR_UPDATE_ON_OPEN */
        }
    }
#ifdef DEBUG_OPEN
    else
        DbgP("$$$$$$$$$$$$$$$$$$$$$$$$$$$$$$$$$$$$$$$$$$\n");

    print_basic_info(1, &nfs41_fcb->BasicInfo);
    print_std_info(1, &nfs41_fcb->StandardInfo);
#endif

    if (entry->u.Open.sinfo.Directory == FALSE) {
        nfs41_set_fileobject_flags(params, pVNetRootContext,
            RxContext->CurrentIrpSp->FileObject);
    }

    /*
     * aglo: 05/10/2012: it seems like always have to invalid the cache if the
     * file has been opened before and being opened again for data access.
     * If the file was opened before, RDBSS might have cached (unflushed) data
     * and by opening it again, we will not have the correct representation of
     * the file size and data content. fileio tests 208, 219, 221.
     * gisburn 2025-12-02: Switching from |RxChangeBufferingState()| with
     * |DISABLE_CACHING| to |RxFlushFcbInSystemCache(fcb, TRUE)| incl.
     * syncing with lazywriter (testing with parallel gcc build shows that
     * just waiting for the lazy writer is not sufficient).
     */
    if (Fcb->OpenCount > 0 && (isDataAccess(params->DesiredAccess) ||
            (nfs41_fcb->changeattr != entry->changeattr)) &&
                !nfs41_fcb->StandardInfo.Directory) {
#ifdef DEBUG_OPEN
        DbgP("nfs41_Create: reopening (changed) file '%wZ'\n",
            SrvOpen->pAlreadyPrefixedName);
#endif
        (void)RxFlushFcbInSystemCache((PFCB)RxContext->pFcb, TRUE);
    }

    /*
     * Enable SRVOpen collapsing for regular files
     *
     * Notes:
     * - RDBSS does not support collapsing for directories
     * - We cannot collapse symlinks, otherwise we get |NFS4ERR_STALE|
     * if we do $ ln -f -s ... # for the same symlink multiple times
     */
    if ((nfs41_fcb->StandardInfo.Directory == FALSE) &&
        (!BooleanFlagOn(entry->u.Open.copts, FILE_OPEN_REPARSE_POINT))) {
        SrvOpen->BufferingFlags |= FCB_STATE_COLLAPSING_ENABLED;
    }

    if (!nfs41_fcb->StandardInfo.Directory &&
        isAttributeOnlyDesiredAccess(params)) {
        SrvOpen->Flags |= SRVOPEN_FLAG_NO_BUFFERING_STATE_CHANGE;
    }

    if (!nfs41_fcb->StandardInfo.Directory &&
            isDataAccess(params->DesiredAccess)) {
        nfs41_srvopen->want_deleg = entry->u.Open.want_deleg;
        nfs41_srvopen->deleg_type = entry->u.Open.deleg_type;

        DbgP("nfs41_Create: "
            "srv_open=0x%p,want_deleg=0x%lx,deleg_type=%lu,changeattr=%llu\n",
            SrvOpen, (unsigned long)nfs41_srvopen->want_deleg,
            (unsigned long)nfs41_srvopen->deleg_type, entry->changeattr);

        /* We always cache file size and file times locally */
        SrvOpen->BufferingFlags |=
            FCB_STATE_FILESIZECACHEING_ENABLED |
            FCB_STATE_FILETIMECACHEING_ENABLED;

        /*
         * We cannot have a file cached on a write-only handle, so we
         * have to set |SRVOPEN_FLAG_DONTUSE_WRITE_CACHING| in this
         * case.
         * The |nfs41_fcb->WriteOnlySrvOpenCount| counter is updated
         * at successful completion below...
         */
        if (nfs41_srvopen->write_only) {
            SrvOpen->Flags |= SRVOPEN_FLAG_DONTUSE_WRITE_CACHING;
            DbgP("nfs41_Create: write-only handle for file '%wZ', "
                "setting SRVOPEN_FLAG_DONTUSE_WRITE_CACHING\n",
                SrvOpen->pAlreadyPrefixedName);
        }

        /* Save constraints needed when a delegation changes later... */
        nfs41_srvopen->write_thru =
            ((params->CreateOptions & FILE_WRITE_THROUGH) != 0) ||
            pVNetRootContext->write_thru;
        nfs41_srvopen->nocache =
            ((params->CreateOptions & FILE_NO_INTERMEDIATE_BUFFERING) != 0) ||
            pVNetRootContext->nocache;
        nfs41_fobx->write_thru = nfs41_srvopen->write_thru;
        nfs41_fobx->nocache = nfs41_srvopen->nocache;

        SrvOpen->BufferingFlags |=
            nfs41_compute_deleg_buffering_state(SrvOpen,
                nfs41_srvopen->deleg_type);
    }

    if ((params->CreateOptions & FILE_DELETE_ON_CLOSE) &&
            (pVNetRootContext->read_only == FALSE)) {
        nfs41_fcb->StandardInfo.DeletePending = TRUE;
    }

#ifdef NFS41_DRIVER_ECP_SUPPORT
    if (qocec) {
        if (qocec->RequestedClasses & QoCFileStatInformation) {
            qocec_file_stat_information(&qocec->StatInformation, nfs41_fcb);

            qocec->ClassesProcessed |= QoCFileStatInformation;
        }

#ifdef NFS41_DRIVER_WSL_SUPPORT
        if (qocec->RequestedClasses & QoCFileLxInformation) {
            qocec_file_stat_lx_information(&qocec->LxInformation,
                nfs41_fcb, pVNetRootContext);

            qocec->ClassesProcessed |= QoCFileLxInformation;
        }
#endif /* NFS41_DRIVER_WSL_SUPPORT */

        qocec->ClassesWithErrors = 0;
        qocec->ClassesWithNoData = 0;

        FsRtlAcknowledgeEcp(qocec);
    }
#endif /* NFS41_DRIVER_ECP_SUPPORT */

    RxContext->Create.ReturnedCreateInformation =
        map_disposition_to_create_retval(params->Disposition, entry->errno);

    RxContext->pFobx->OffsetOfNextEaToReturn = 1;
    RxContext->CurrentIrp->IoStatus.Information =
        RxContext->Create.ReturnedCreateInformation;
    status = RxContext->CurrentIrp->IoStatus.Status = STATUS_SUCCESS;

    if (nfs41_srvopen->write_only) {
        ASSERT(nfs41_fcb->WriteOnlySrvOpenCount >= 0);
        ASSERT(nfs41_fcb->WriteOnlySrvOpenCount < MAXLONG);

        /* FIXME: Should we recalculate the buffering state after this ? */
        nfs41_fcb->WriteOnlySrvOpenCount++;

        DbgP("nfs41_Create: "
            "nfs41_fcb->WriteOnlySrvOpenCount=%ld\n",
            (long)nfs41_fcb->WriteOnlySrvOpenCount);
    }

out:
    if (status) {
        if (nfs41_srvopen->sec_ctx.ClientToken) {
            SeDeleteClientSecurity(&nfs41_srvopen->sec_ctx);
            nfs41_srvopen->sec_ctx.ClientToken = NULL;
        }
    }

    if (entry) {
        nfs41_UpcallDestroy(entry);
    }

#ifdef ENABLE_TIMINGS
    t2 = KeQueryPerformanceCounter(NULL);
    if ((params->DesiredAccess & FILE_READ_DATA) ||
            (params->DesiredAccess & FILE_WRITE_DATA) ||
            (params->DesiredAccess & FILE_APPEND_DATA) ||
            (params->DesiredAccess & FILE_EXECUTE)) {
        InterlockedIncrement(&DevExt->timings.open.tops);
        InterlockedAdd64(&DevExt->timings.open.ticks,
            t2.QuadPart - t1.QuadPart);
#ifdef ENABLE_INDV_TIMINGS
    DbgP("nfs41_Create open delta = %d op=%d sum=%d\n",
        t2.QuadPart - t1.QuadPart,
        DevExt->timings.open.tops,
        DevExt->timings.open.ticks);
#endif
    } else {
        InterlockedIncrement(&DevExt->timings.lookup.tops);
        InterlockedAdd64(&DevExt->timings.lookup.ticks,
            t2.QuadPart - t1.QuadPart);
#ifdef ENABLE_INDV_TIMINGS
    DbgP("nfs41_Create lookup delta = %d op=%d sum=%d\n",
        t2.QuadPart - t1.QuadPart,
        DevExt->timings.lookup.tops,
        DevExt->timings.lookup.ticks);
#endif
    }
#endif
#ifdef DEBUG_OPEN
    DbgEx();
#endif

    FsRtlExitFileSystem();
    return status;
}

NTSTATUS nfs41_ShouldTryToCollapseThisOpen(
    IN OUT PRX_CONTEXT RxContext)
{
#ifdef NFS41_DRIVER_COLLAPSEOPEN
    NTSTATUS status = STATUS_SUCCESS;
    PNFS41_FCB nfs41_fcb = NFS41GetFcbExtension(RxContext->pFcb);
    PMRX_SRV_OPEN SrvOpen = RxContext->pRelevantSrvOpen;
    PNFS41_V_NET_ROOT_EXTENSION pVNetRootContext =
        NFS41GetVNetRootExtension(RxContext->Create.pVNetRoot);
    PNFS41_SRV_OPEN nfs41_srvopen = NFS41GetSrvOpenExtension(SrvOpen);

    if (SrvOpen == NULL) {
#ifdef DEBUG_COLLAPSEOPEN
        DbgP("nfs41_ShouldTryToCollapseThisOpen: "
            "SrvOpen==NULL, status=STATUS_SUCCESS\n");
#endif /* DEBUG_COLLAPSEOPEN */
        return STATUS_SUCCESS;
    }

    if (!pVNetRootContext->srvopencollapse) {
        status = STATUS_MORE_PROCESSING_REQUIRED;
        goto out;
    }

    if (nfs41_fcb->StandardInfo.Directory) {
        status = STATUS_MORE_PROCESSING_REQUIRED;
        goto out;
    }

#ifdef NFS41_DRIVER_MARK_OVERWRITTEN_LINKRENAME_DST_PATH_SRVOPEN_AS_STALE
    if (nfs41_srvopen->stale) {
        DbgP("nfs41_ShouldTryToCollapseThisOpen: "
            "filename='%wZ' nfs41_srvopen->stale set, cannot collapse\n",
            SrvOpen->pAlreadyPrefixedName);
        status = STATUS_MORE_PROCESSING_REQUIRED;
        goto out;
    }
#endif /* NFS41_DRIVER_MARK_OVERWRITTEN_LINKRENAME_DST_PATH_SRVOPEN_AS_STALE */

#ifdef WINBUG_NO_COLLAPSE_IF_PRIMARYGROUPS_DIFFER
    /*
     * Reject srvopens if the primary group used to create
     * |RxContext->pRelevantSrvOpen| does not match the current primary group
     *
     * Example:
     * $ bash -c $'command exec {n}<x.c ; newgrp cygwingrp2 bash -c \'id -a ; \
     * for ((i=0 ; i < 5 ; i++)) ; do (command exec {nn}<x.c) done\''
     *
     * What happens here is that we start with primarygroup="None",
     * start bash.exe, obtain a read file handle for file "x.c".
     * Then we call newgrp to run a new bash.exe with a different primarygroup
     * ("cygwingrp2", but same user), and request read file handles for "x.c"
     * again.
     * |MRxCollapseOpen()| is called to collapse the open request for "x.c"
     * with primarygroup="cygwingrp2" into the SRV_OPEN which was created for
     * primarygroup="Kein" - which leads to a privilege escalation if group
     * "Kein" has access to the file but group "cygwingrp2" does not.
     */

    /*
     * |pg_sidbuff| - Note that buffers with SID values must be 16byte
     * aligned on Windows 10/32bit
     */
#if defined(__clang__)
    /* clang */
    char pg_sidbuff[MAX_SID_BUFFER_SIZE] __attribute__((aligned(16)));
#elif defined(_MSC_VER)
    /* Visual Studio */
    __declspec(align(16)) char pg_sidbuff[MAX_SID_BUFFER_SIZE];
#else
#error Compiler not supported yet
#endif /* |_MSC_VER| */
    PSID pg_sid = (PSID)&pg_sidbuff[0];

    (void)get_primarygroup_id(pg_sid);

    if (RtlEqualSid(pg_sid, nfs41_srvopen->open_pg_sid)) {
        status = STATUS_SUCCESS;
    }
    else {
        wchar_t pg_sid_string_buf[200];
        UNICODE_STRING pg_sid_string = {
            .Buffer = pg_sid_string_buf,
            .Length = 0,
            .MaximumLength = sizeof(pg_sid_string_buf)
        };

        wchar_t srvopen_pg_sid_string_buf[200];
        UNICODE_STRING srvopen_pg_sid_string = {
            .Buffer = srvopen_pg_sid_string_buf,
            .Length = 0,
            .MaximumLength = sizeof(srvopen_pg_sid_string_buf)
        };

        (void)RtlConvertSidToUnicodeString(&pg_sid_string, pg_sid, FALSE);
        (void)RtlConvertSidToUnicodeString(&srvopen_pg_sid_string,
            nfs41_srvopen->open_pg_sid, FALSE);
        DbgP("nfs41_ShouldTryToCollapseThisOpen: "
            "Threads pg SID('%wZ') != nfs41_srvopen->open_pg_sid('%wZ')\n",
            &pg_sid_string,
            &srvopen_pg_sid_string);

        status = STATUS_MORE_PROCESSING_REQUIRED;
        goto out;
    }
#else
    status = STATUS_SUCCESS;
#endif /* WINBUG_NO_COLLAPSE_IF_PRIMARYGROUPS_DIFFER */

out:
#ifdef DEBUG_COLLAPSEOPEN
    DbgP("nfs41_ShouldTryToCollapseThisOpen: filename='%wZ', status=0x%lx\n",
        SrvOpen->pAlreadyPrefixedName,
        (long)status);
#endif /* DEBUG_COLLAPSEOPEN */

    return status;
#else
    if (RxContext->pRelevantSrvOpen == NULL)
        return STATUS_SUCCESS;
    return STATUS_MORE_PROCESSING_REQUIRED;
#endif /* NFS41_DRIVER_COLLAPSEOPEN */
}

/*
 * |nfs41_CollapseOpen()| - like |nfs41_Create()|, but use an existing
 * |MRX_SRV_OPEN|.
 * This means one |MRX_SRV_OPEN| can have multiple |NFS41_FOBX|/|FILE_OBJECTS|
 * if the access parameters match.
 */
NTSTATUS nfs41_CollapseOpen(
    IN OUT PRX_CONTEXT RxContext)
{
#ifdef NFS41_DRIVER_COLLAPSEOPEN
    PNFS41_DEVICE_EXTENSION restrict DevExt =
        NFS41GetDeviceExtensionFromRxContext(RxContext);
    NTSTATUS status;
    nfs41_updowncall_entry *entry = NULL;
    PNT_CREATE_PARAMETERS params = &RxContext->Create.NtCreateParameters;
    PMRX_SRV_OPEN SrvOpen = RxContext->pRelevantSrvOpen;
    PNFS41_SRV_OPEN nfs41_srvopen = NFS41GetSrvOpenExtension(SrvOpen);
    PNFS41_V_NET_ROOT_EXTENSION pVNetRootContext =
        NFS41GetVNetRootExtension(SrvOpen->pVNetRoot);
    PNFS41_NETROOT_EXTENSION pNetRootContext =
        NFS41GetNetRootExtension(SrvOpen->pVNetRoot->pNetRoot);
    PMRX_FCB Fcb = RxContext->pFcb;
    PNFS41_FCB nfs41_fcb = NFS41GetFcbExtension(Fcb);

    FsRtlEnterFileSystem();

    /*
     * FIXME/ToDo:
     * - Check whether Cygwin/SFU EA must be handled
     */

#ifdef NFS41_DRIVER_ECP_SUPPORT
#ifdef DEBUG_EXTENDEDCREATEPARAMETERS
    debug_printirpecps(RxContext->CurrentIrp);
#endif /* DEBUG_EXTENDEDCREATEPARAMETERS */

    PQUERY_ON_CREATE_ECP_CONTEXT qocec =
        get_queryoncreateecpcontext(RxContext->CurrentIrp);
    if (qocec) {
#ifdef DEBUG_EXTENDEDCREATEPARAMETERS
        DbgP("nfs41_CollapseOpen: "
            "QUERY_ON_CREATE_ECP_CONTEXT.RequestedClasses=0x%lx\n",
            qocec->RequestedClasses);
#endif /* DEBUG_EXTENDEDCREATEPARAMETERS */
    }
#endif /* NFS41_DRIVER_ECP_SUPPORT */

    status = nfs41_createnetfobx(RxContext, SrvOpen);
    if (status)
        goto out;
#ifdef DEBUG_OPEN
    DbgP("nfs41_CollapseOpen: created RxContext->pFobx=0x%p\n",
        RxContext->pFobx);
#endif /* DEBUG_OPEN */

    status = nfs41_UpcallCreate(DevExt,
        NFS41_SYSOP_COLLAPSE_OPEN,
        &nfs41_srvopen->sec_ctx, pVNetRootContext->session,
        nfs41_srvopen->nfs41_open_state, pNetRootContext->nfs41d_version,
        SrvOpen->pAlreadyPrefixedName,
        &entry);
    if (status)
        goto out;

    entry->u.CollapseOpen.srv_open = SrvOpen;
    entry->u.CollapseOpen.fobx = RxContext->pFobx;

    status = nfs41_UpcallWaitForReply(DevExt, entry, pVNetRootContext->timeout);
    if (status) {
        /* Timeout - |nfs41_downcall()| will free |entry|+contents */
        entry = NULL;
        goto out;
    }

    status = map_close_errors(entry->status);
    if (status)
        goto out;

#ifdef NFS41_DRIVER_ECP_SUPPORT
    if (qocec) {
        if (qocec->RequestedClasses & QoCFileStatInformation) {
            qocec_file_stat_information(&qocec->StatInformation, nfs41_fcb);

            qocec->ClassesProcessed |= QoCFileStatInformation;
        }

#ifdef NFS41_DRIVER_WSL_SUPPORT
        if (qocec->RequestedClasses & QoCFileLxInformation) {
            qocec_file_stat_lx_information(&qocec->LxInformation,
                nfs41_fcb, pVNetRootContext);

            qocec->ClassesProcessed |= QoCFileLxInformation;
        }
#endif /* NFS41_DRIVER_WSL_SUPPORT */

        qocec->ClassesWithErrors = 0;
        qocec->ClassesWithNoData = 0;

        FsRtlAcknowledgeEcp(qocec);
    }
#endif /* NFS41_DRIVER_ECP_SUPPORT */

    if (nfs41_fcb->StandardInfo.Directory == FALSE) {
        nfs41_set_fileobject_flags(params, pVNetRootContext,
            RxContext->CurrentIrpSp->FileObject);
    }

    RxContext->pFobx->OffsetOfNextEaToReturn = 1; /* FIXME: Why ? */

    status = STATUS_SUCCESS;

out:
    if (entry) {
        nfs41_UpcallDestroy(entry);
    }

#ifdef DEBUG_COLLAPSEOPEN
    DbgP("nfs41_CollapseOpen: collapsingopen for '%wZ', status=0x%lx\n",
        SrvOpen->pAlreadyPrefixedName,
        (long)status);
#endif /* DEBUG_COLLAPSEOPEN */

    FsRtlExitFileSystem();
#else
    NTSTATUS status = STATUS_MORE_PROCESSING_REQUIRED;
#endif /* NFS41_DRIVER_COLLAPSEOPEN */
    return status;
}

NTSTATUS map_close_errors(
    DWORD status)
{
    switch (status) {
    case NO_ERROR:              return STATUS_SUCCESS;
    case ERROR_FILE_NOT_FOUND:  return STATUS_NO_SUCH_FILE;
    case ERROR_NETNAME_DELETED: return STATUS_NETWORK_NAME_DELETED;
    case ERROR_DIR_NOT_EMPTY:   return STATUS_DIRECTORY_NOT_EMPTY;
    case ERROR_FILE_INVALID:    return STATUS_FILE_INVALID;
    case ERROR_DISK_FULL:       return STATUS_DISK_FULL;
    case ERROR_DISK_QUOTA_EXCEEDED: return STATUS_DISK_QUOTA_EXCEEDED;
    case ERROR_FILE_TOO_LARGE:  return STATUS_FILE_TOO_LARGE;
    default:
        print_error("map_close_errors: "
            "failed to map windows ERROR_0x%lx to NTSTATUS; "
            "defaulting to STATUS_INTERNAL_ERROR\n",
            (long)status);
    case ERROR_INTERNAL_ERROR:  return STATUS_INTERNAL_ERROR;
    }
}

/* |MRxCleanupFobx()| is usually called before |MRxCloseSrvOpen()| */
NTSTATUS
nfs41_CleanupFobx(
    IN PRX_CONTEXT RxContext)
{
    PNFS41_DEVICE_EXTENSION restrict DevExt =
        NFS41GetDeviceExtensionFromRxContext(RxContext);
    NTSTATUS status = STATUS_INSUFFICIENT_RESOURCES;
    nfs41_updowncall_entry *entry = NULL;
    __notnull PMRX_SRV_OPEN SrvOpen = RxContext->pRelevantSrvOpen;
    __notnull PMRX_FOBX Fobx = RxContext->pFobx;
    __notnull PNFS41_SRV_OPEN nfs41_srvopen = NFS41GetSrvOpenExtension(SrvOpen);
    __notnull PNFS41_V_NET_ROOT_EXTENSION pVNetRootContext =
        NFS41GetVNetRootExtension(SrvOpen->pVNetRoot);
    __notnull PNFS41_NETROOT_EXTENSION pNetRootContext =
        NFS41GetNetRootExtension(SrvOpen->pVNetRoot->pNetRoot);

#ifdef DEBUG_CLOSE
    DbgP("nfs41_CleanupFobx: FileName is '%wZ'\n",
        &RxContext->CurrentIrpSp->FileObject->FileName);
#endif /* DEBUG_CLOSE */

    status = nfs41_UpcallCreate(DevExt,
        NFS41_SYSOP_CLEANUP_FOBX,
        &nfs41_srvopen->sec_ctx, pVNetRootContext->session,
        nfs41_srvopen->nfs41_open_state, pNetRootContext->nfs41d_version,
        SrvOpen->pAlreadyPrefixedName, &entry);
    if (status)
        goto out;

    entry->u.CleanupFobx.srv_open = SrvOpen;
    entry->u.CleanupFobx.fobx = Fobx;

    status = nfs41_UpcallWaitForReply(DevExt, entry, pVNetRootContext->timeout);
    if (status) {
        /* Timeout - |nfs41_downcall()| will free |entry|+contents */
        entry = NULL;
        goto out;
    }

    status = map_close_errors(entry->status);

out:
    if (entry) {
        nfs41_UpcallDestroy(entry);
    }
    return status;
}


NTSTATUS nfs41_CloseSrvOpen(
    IN OUT PRX_CONTEXT RxContext)
{
    PNFS41_DEVICE_EXTENSION restrict DevExt =
        NFS41GetDeviceExtensionFromRxContext(RxContext);
    NTSTATUS status = STATUS_INSUFFICIENT_RESOURCES;
    nfs41_updowncall_entry *entry = NULL;
    __notnull PMRX_SRV_OPEN SrvOpen = RxContext->pRelevantSrvOpen;
    __notnull PNFS41_SRV_OPEN nfs41_srvopen = NFS41GetSrvOpenExtension(SrvOpen);
    __notnull PNFS41_V_NET_ROOT_EXTENSION pVNetRootContext =
        NFS41GetVNetRootExtension(SrvOpen->pVNetRoot);
    __notnull PNFS41_NETROOT_EXTENSION pNetRootContext =
        NFS41GetNetRootExtension(SrvOpen->pVNetRoot->pNetRoot);
    __notnull PNFS41_FCB nfs41_fcb = NFS41GetFcbExtension(RxContext->pFcb);
#ifdef ENABLE_TIMINGS
    LARGE_INTEGER t1, t2;
    t1 = KeQueryPerformanceCounter(NULL);
#endif

#ifdef DEBUG_CLOSE
    DbgEn();
    print_debug_header(RxContext);
#endif
    FsRtlEnterFileSystem();

    if (nfs41_srvopen->write_only) {
        DbgP("nfs41_CloseSrvOpen: "
            "nfs41_fcb->WriteOnlySrvOpenCount=%ld\n",
            (long)nfs41_fcb->WriteOnlySrvOpenCount);

        ASSERT(nfs41_fcb->WriteOnlySrvOpenCount > 0);

        /* FIXME: Should we recalculate the buffering state after this ? */
        nfs41_fcb->WriteOnlySrvOpenCount--;
    }

    /*
     * Remove offloadcontext before the |NFS41_SYSOP_CLOSE| upcall, so
     * noone can issue a request while the NFS file handle is being destroyed
     *
     * FIXME: |FSCTL_OFFLOAD_WRITE| specfifies |STATUS_FILE_CLOSED|
     * which should be used if the file is getting closed, or using a
     * |STORAGE_OFFLOAD_TOKEN| for a file which is no longer open
     */
    nfs41_remove_offloadcontext_for_srvopen(DevExt, SrvOpen);

    status = nfs41_UpcallCreate(DevExt,
        NFS41_SYSOP_CLOSE, &nfs41_srvopen->sec_ctx,
        pVNetRootContext->session, nfs41_srvopen->nfs41_open_state,
        pNetRootContext->nfs41d_version, SrvOpen->pAlreadyPrefixedName, &entry);
    if (status) goto out;

    entry->u.Close.srv_open = SrvOpen;
    if (nfs41_fcb->StandardInfo.DeletePending)
        nfs41_fcb->DeletePending = TRUE;
    /*
     * Note that we can delete directories right away
     * (NTFS allows deleting a dir which has open handles)
     */
    if ((RxContext->pFcb->OpenCount == 0) ||
        (nfs41_fcb->StandardInfo.DeletePending &&
            nfs41_fcb->StandardInfo.Directory))
        entry->u.Close.remove = nfs41_fcb->StandardInfo.DeletePending;
    if (!RxContext->pFcb->OpenCount)
        entry->u.Close.renamed = nfs41_fcb->Renamed;

    status = nfs41_UpcallWaitForReply(DevExt, entry, pVNetRootContext->timeout);
    if (status) {
        /* Timeout - |nfs41_downcall()| will free |entry|+contents */
        entry = NULL;
        goto out;
    }

    if (nfs41_srvopen->sec_ctx.ClientToken != NULL) {
        SeDeleteClientSecurity(&nfs41_srvopen->sec_ctx);
        nfs41_srvopen->sec_ctx.ClientToken = NULL;
    }

    /* map windows ERRORs to NTSTATUS */
    status = map_close_errors(entry->status);

out:
    if (entry) {
        nfs41_UpcallDestroy(entry);
    }
#ifdef ENABLE_TIMINGS
    t2 = KeQueryPerformanceCounter(NULL);
    InterlockedIncrement(&DevExt->timings.close.tops);
    InterlockedAdd64(&DevExt->timings.close.ticks,
        t2.QuadPart - t1.QuadPart);
#ifdef ENABLE_INDV_TIMINGS
    DbgP("nfs41_CloseSrvOpen delta = %d op=%d sum=%d\n",
        t2.QuadPart - t1.QuadPart,
        DevExt->timings.close.tops,
        DevExt->timings.close.ticks);
#endif
#endif
#ifdef DEBUG_CLOSE
    DbgEx();
#endif

    FsRtlExitFileSystem();
    return status;
}

/* |MRxDeallocateForFobx()| is usually called after |MRxCloseSrvOpen()| */
NTSTATUS nfs41_DeallocateForFobx(
    IN OUT PMRX_FOBX pFobx)
{
#ifdef DEBUG_CLOSE
    DbgP("nfs41_DeallocateForFobx: FileName is '%wZ'\n",
        pFobx->pSrvOpen->pAlreadyPrefixedName);
#endif /* DEBUG_CLOSE */

    return STATUS_SUCCESS;
}

NTSTATUS nfs41_invalidate_cache(
    IN PRX_CONTEXT RxContext)
{
    PLOWIO_CONTEXT LowIoContext = &RxContext->LowIoContext;
    const unsigned char *tmp = LowIoContext->ParamsFor.IoCtl.pInputBuffer;
    PMRX_SRV_OPEN srv_open;
    ULONG want_deleg = 0;
    ULONG deleg_type;
    NTSTATUS status;

    if (LowIoContext->ParamsFor.IoCtl.InputBufferLength <
            (sizeof(HANDLE) + sizeof(ULONG)))
        return STATUS_BUFFER_TOO_SMALL;

    UPDOWNCALL_MEMCPY(&srv_open, tmp, sizeof(HANDLE));
    tmp += sizeof(HANDLE);
    UPDOWNCALL_MEMCPY(&deleg_type, tmp, sizeof(ULONG));
    //tmp += sizeof(ULONG);

    switch (deleg_type) {
        case NFS41_OPEN_DELEGATE_NONE:
        case NFS41_OPEN_DELEGATE_READ:
        case NFS41_OPEN_DELEGATE_WRITE:
        case NFS41_OPEN_DELEGATE_NONE_EXT:
            break;
        default:
            status = STATUS_INVALID_PARAMETER;
            goto out;
    }

    __try {
        PNFS41_SRV_OPEN nfs41_srvopen = NFS41GetSrvOpenExtension(srv_open);
        want_deleg = nfs41_srvopen->want_deleg;
        nfs41_srvopen->deleg_type = (nfs41_open_delegation_type)deleg_type;
#ifdef DEBUG_INVALIDATE_CACHE
        DbgP("nfs41_invalidate_cache: "
            "srv_open=0x%p,filename='%wZ',want_deleg=0x%lx,"
            "deleg_type=%lu\n",
            srv_open,
            srv_open->pAlreadyPrefixedName,
            (unsigned long)want_deleg,
            (unsigned long)deleg_type);
#endif /* DEBUG_INVALIDATE_CACHE */
        RxIndicateChangeOfBufferingStateForSrvOpen(
            srv_open->pFcb->pNetRoot->pSrvCall, srv_open,
            srv_open->Key, ULongToPtr(deleg_type));
        status = STATUS_SUCCESS;
    } __except(EXCEPTION_EXECUTE_HANDLER) {
        NTSTATUS code;
        code = GetExceptionCode();
        print_error("nfs41_invalidate_cache: "
            "srv_open=0x%p,filename='%wZ',want_deleg=0x%lx,"
            "deleg_type=%lu: "
            "RxIndicateChangeOfBufferingStateForSrvOpen() "
            "failed due to exception 0x%lx\n",
            srv_open,
            srv_open->pAlreadyPrefixedName,
            (unsigned long)want_deleg,
            (unsigned long)deleg_type,
            (long)code);
        status = STATUS_INTERNAL_ERROR;
    }

out:
    return status;
}

ULONG nfs41_compute_deleg_buffering_state(
    IN PMRX_SRV_OPEN srv_open,
    IN nfs41_open_delegation_type deleg_type)
{
    PNFS41_SRV_OPEN nfs41_srvopen = NFS41GetSrvOpenExtension(srv_open);
    PNFS41_FCB nfs41_fcb = NFS41GetFcbExtension(srv_open->pFcb);
    ULONG fcbstate = 0;

    /*
     * Disable data buffering and caching on every |SRV_OPEN| for this
     * FCB while at least one write-only SRV_OPEN exists
     */
    ASSERT(nfs41_fcb->WriteOnlySrvOpenCount >= 0);
    if (nfs41_fcb->WriteOnlySrvOpenCount > 0) {
        fcbstate = 0;
        goto out;
    }

    /*
     * Configure read buffering based on |deleg_type| and
     * |params->DesiredAccess|
     */
    if (!nfs41_srvopen->nocache &&
            (srv_open->DesiredAccess &
                (FILE_READ_DATA | FILE_EXECUTE)) &&
            ((deleg_type == NFS41_OPEN_DELEGATE_READ) ||
             (deleg_type == NFS41_OPEN_DELEGATE_WRITE))) {
        fcbstate |= FCB_STATE_READBUFFERING_ENABLED |
            FCB_STATE_READCACHING_ENABLED;
    }

    /*
     * Configure write buffering based on |deleg_type| and
     * |params->DesiredAccess|
     */
    if (!nfs41_srvopen->nocache && !nfs41_srvopen->write_thru &&
            (srv_open->DesiredAccess & (FILE_WRITE_DATA | FILE_APPEND_DATA)) &&
            (deleg_type == NFS41_OPEN_DELEGATE_WRITE)) {
        fcbstate |= FCB_STATE_WRITECACHING_ENABLED |
            FCB_STATE_WRITEBUFFERING_ENABLED;
    }

out:
    DbgP("nfs41_compute_deleg_buffering_state"
        "(srv_open(=0x%p)=(filename='%wZ'),want_deleg=0x%lx,"
        "deleg_type=%lu):"
        "nc=%d,wt=%d,DesiredAccess=(0x%lx,wronly=%d): "
        "fcbstate=(state=0x%lx(rc=%d,wc=%d))\n",
        srv_open,
        srv_open->pAlreadyPrefixedName,
        (unsigned long)nfs41_srvopen->want_deleg,
        (unsigned long)deleg_type,
        (int)nfs41_srvopen->nocache,
        (int)nfs41_srvopen->write_thru,
        (long)srv_open->DesiredAccess,
        (int)nfs41_srvopen->write_only,
        (long)fcbstate,
        ((int)(fcbstate & FCB_STATE_READCACHING_ENABLED)?1:0),
        ((int)(fcbstate & FCB_STATE_WRITECACHING_ENABLED)?1:0));

    return fcbstate;
}

NTSTATUS nfs41_ComputeNewBufferingState(
    IN OUT PMRX_SRV_OPEN pSrvOpen,
    IN PVOID pMRxContext,
    OUT ULONG *pNewBufferingState)
{
    NTSTATUS status;
    nfs41_open_delegation_type deleg_type =
        (nfs41_open_delegation_type)PtrToUlong(pMRxContext);
#ifdef DEBUG_CACHE
    PNFS41_SRV_OPEN nfs41_srvopen =
        NFS41GetSrvOpenExtension(pSrvOpen);
#endif /* DEBUG_CACHE */
    ULONG fcbstate;

    switch (deleg_type) {
        case NFS41_OPEN_DELEGATE_NONE:
        case NFS41_OPEN_DELEGATE_READ:
        case NFS41_OPEN_DELEGATE_WRITE:
        case NFS41_OPEN_DELEGATE_NONE_EXT:
            break;
        default:
            status = STATUS_INVALID_PARAMETER;
            goto out;
    }

    /*
     * Clear flags which |nfs41_compute_deleg_buffering_state()|
     * will recalculate
     */
    fcbstate = pSrvOpen->BufferingFlags &
        ~(FCB_STATE_READBUFFERING_ENABLED |
          FCB_STATE_READCACHING_ENABLED |
          FCB_STATE_WRITECACHING_ENABLED |
          FCB_STATE_WRITEBUFFERING_ENABLED);

    fcbstate |= nfs41_compute_deleg_buffering_state(pSrvOpen, deleg_type);

#ifdef DEBUG_CACHE
    DbgP("nfs41_ComputeNewBufferingState"
        "(pSrvOpen(=0x%p)=(filename='%wZ',BufferingFlags=0x%lx)):"
        "want_deleg=0x%lx,deleg_type=%lu,DesiredAccess=0x%lx,"
        "*pNewBufferingState=0x%lx\n",
        pSrvOpen,
        pSrvOpen->pAlreadyPrefixedName,
        (long)pSrvOpen->BufferingFlags,
        (unsigned long)nfs41_srvopen->want_deleg,
        (unsigned long)deleg_type,
        (unsigned long)pSrvOpen->DesiredAccess,
        (long)fcbstate);
#endif /* DEBUG_CACHE */

    *pNewBufferingState = fcbstate;

    status = STATUS_SUCCESS;

out:
    return status;
}
