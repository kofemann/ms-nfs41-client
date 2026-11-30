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

#ifndef __NFS41_DAEMON_UPCALL_H__
#define __NFS41_DAEMON_UPCALL_H__ 1

#include "nfs41_build_features.h"
#include "nfs41_ops.h"
#include "nfs41_driver.h"
#include "from_kernel.h"

#define NFSCLIENTDAEMON_VERSION_MISMATCH 116

/* structures for upcall arguments */
typedef struct __mount_upcall_args {
    const char *hostport; /* hostname, or hostname@port */
    const char *path;
    DWORD       sec_flavor;
    DWORD       rsize;
    DWORD       wsize;
    DWORD       use_nfspubfh;
#ifdef NFS41_DRIVER_MOUNT_UNCTAGNUMS
    DWORD       unctagnum;
#endif /* NFS41_DRIVER_MOUNT_UNCTAGNUMS */
    DWORD       write_thru;
    DWORD       nocache;
    DWORD       nfsvers;
    DWORD       lease_time;
    NFS41_FILE_FS_ATTRIBUTE_INFORMATION FsAttrs;
} mount_upcall_args;

typedef struct __open_upcall_args {
    nfs41_abs_path symlink;
    FILE_BASIC_INFORMATION basic_info;
    FILE_STANDARD_INFORMATION std_info;
    ULONGLONG fileid;
    ULONGLONG fsid_major, fsid_minor;
    const char *path;
    tristate_bool is_caseinsensitive_volume;
    BOOLEAN isvolumemntpt;
    ULONG access_mask;
    ULONG access_mode;
    ULONG file_attrs;
    ULONG disposition;
    ULONG create_opts;
#ifdef NFS41_DRIVER_ALLOW_CREATEFILE_ACLS
    ULONG sec_desc_len;
    PSECURITY_DESCRIPTOR sec_desc;
#endif /* NFS41_DRIVER_ALLOW_CREATEFILE_ACLS */
    LONG open_owner_id;
    uint32_t mode;
#ifdef NFS41_DRIVER_FEATURE_LOCAL_UIDGID_IN_NFSV3ATTRIBUTES
    /* |local_uid| - |FATTR4_OWNER| idmapped into local uid */
    DWORD local_uid;
    /* |local_gid| - |FATTR4_OWNER_GROUP| idmapped into local gid */
    DWORD local_gid;
#endif /* NFS41_DRIVER_FEATURE_LOCAL_UIDGID_IN_NFSV3ATTRIBUTES */
    ULONGLONG changeattr;
    HANDLE srv_open;
    HANDLE fobx;
    DWORD want_deleg;
    DWORD deleg_type;
    PFILE_FULL_EA_INFORMATION ea;
    BOOLEAN created;
    BOOLEAN symlink_embedded;
    nfs41_sysop_open_symlinktarget_type symlinktarget_type;
} open_upcall_args;

typedef struct __collapse_open_upcall_args {
    HANDLE srv_open;
    HANDLE fobx;
} collapse_open_upcall_args;

typedef struct __cleanup_fobx_upcall_args {
    HANDLE srv_open;
    HANDLE fobx;
} cleanup_fobx_upcall_args;

typedef struct __close_upcall_args {
    HANDLE srv_open;
    const char *path;
    BOOLEAN remove;
    BOOLEAN renamed;
} close_upcall_args;

typedef struct __readwrite_upcall_args {
    unsigned char *buffer;
    ULONGLONG offset;
    ULONG len;
    ULONG out_len;
    ULONGLONG changeattr;
} readwrite_upcall_args;

typedef struct __lock_upcall_args {
    uint64_t offset;
    uint64_t length;
    BOOLEAN exclusive;
    BOOLEAN blocking;
    BOOLEAN acquired;
} lock_upcall_args;

typedef struct __unlock_upcall_args {
    uint32_t count;
    unsigned char *buf;
    uint32_t buf_len;
} unlock_upcall_args;

typedef struct __getattr_upcall_args {
    FILE_BASIC_INFORMATION basic_info;
    FILE_STANDARD_INFORMATION std_info;
    FILE_ATTRIBUTE_TAG_INFORMATION tag_info;
    FILE_INTERNAL_INFORMATION intr_info;
    FILE_NETWORK_OPEN_INFORMATION network_info;
    FILE_REMOTE_PROTOCOL_INFORMATION remote_protocol_info;
    FILE_ID_INFORMATION id_info;
#ifdef NFS41_DRIVER_WSL_SUPPORT
    FILE_STAT_INFORMATION stat_info;
    FILE_STAT_LX_INFORMATION stat_lx_info;
#endif /* NFS41_DRIVER_WSL_SUPPORT */
#ifdef NFS41_DRIVER_WINSTREAMS_SUPPORT
    PFILE_STREAM_INFORMATION stream_info_list;
    ULONG stream_info_list_size;
#endif /* NFS41_DRIVER_WINSTREAMS_SUPPORT */
    int query_class;
    int buf_len;
    int query_reply_len;
    ULONGLONG changeattr;
} getattr_upcall_args;

typedef struct __setattr_upcall_args {
    const char *path;
    nfs41_root *root;
    nfs41_open_state *state;
    unsigned char *buf;
    uint32_t buf_len;
    int set_class;
    ULONGLONG changeattr;
    /* Downcall info */
#ifdef NFS41_DRIVER_MARK_OVERWRITTEN_LINKRENAME_DST_PATH_SRVOPEN_AS_STALE
    BOOLEAN linkrename_stale_dst_path_replaced;
    nfs41_abs_path rename_stale_dst_path;
#endif /* NFS41_DRIVER_MARK_OVERWRITTEN_LINKRENAME_DST_PATH_SRVOPEN_AS_STALE */
} setattr_upcall_args;

typedef struct __getexattr_upcall_args {
    unsigned char *buf;
    uint32_t buf_len;
    ULONG eaindex;
    unsigned char *ealist;
    uint32_t ealist_len;
    uint32_t overflow;
    BOOLEAN single;
    BOOLEAN restart;
} getexattr_upcall_args;


typedef struct __setexattr_upcall_args {
    unsigned char *buf;
    uint32_t buf_len;
    uint32_t mode;
    ULONGLONG changeattr;
} setexattr_upcall_args;

typedef struct __readdir_upcall_args {
    const char *filter;
    nfs41_root *root;
    nfs41_open_state *state;
    int buf_len;
    int query_class;
    int query_reply_len;
    BOOLEAN initial;
    BOOLEAN restart;
    BOOLEAN single;
    unsigned char *kbuf;
} readdir_upcall_args;

typedef struct __setreparse_upcall_args {
    USHORT reparsebuflen;
    void *reparsebuf;
} setreparse_upcall_args;

typedef struct __getreparse_upcall_args {
    nfs41_abs_path target_get;
    unsigned char *reparsebuffer;
    USHORT reparsebuffer_len;
} getreparse_upcall_args;

typedef struct __volume_upcall_args {
    FS_INFORMATION_CLASS query;
    int len;
    union {
#pragma warning( push )
/* Disable warning C4201 ("nonstandard extension used: nameless struct/union") */
#pragma warning (disable : 4201)
        struct {
            FILE_FS_VOLUME_INFORMATION volume_info;
            wchar_t volumelabelbuffer[MAX_PATH+1];
        };
#pragma warning( pop )
        FILE_FS_SIZE_INFORMATION size;
        NFS41_FILE_FS_ATTRIBUTE_INFORMATION attribute;
        FILE_FS_FULL_SIZE_INFORMATION fullsize;
        FILE_FS_SECTOR_SIZE_INFORMATION sector_size;
    } info;
} volume_upcall_args;

typedef struct __getacl_upcall_args {
    SECURITY_INFORMATION query_secinfo;
    PSECURITY_DESCRIPTOR sec_desc;
    DWORD sec_desc_len;
} getacl_upcall_args;

typedef struct __setacl_upcall_args {
    SECURITY_INFORMATION query_secinfo;
    PSECURITY_DESCRIPTOR sec_desc;
    ULONGLONG changeattr;
    uint32_t mode;
} setacl_upcall_args;

typedef struct __queryallocatedranges_upcall_args {
    FILE_ALLOCATED_RANGE_BUFFER     inrange;
    HANDLE                          outbuffer;
    ULONG                           outbuffersize;
    BOOLEAN                         buffer_overflow;
    ULONG                           returned_size;
} queryallocatedranges_upcall_args;

typedef struct __setzerodata_upcall_args {
    FILE_ZERO_DATA_INFORMATION  setzerodata;
    ULONGLONG                   changeattr;
} setzerodata_upcall_args;

typedef struct __duplicatedata_upcall_args {
    nfs41_open_state    *src_state;
    LONGLONG            srcfileoffset;
    LONGLONG            destfileoffset;
    LONGLONG            bytecount;
    ULONGLONG           changeattr;
    ULONGLONG           file_size;
    ULONGLONG           space_used;
    uint32_t            mode;
    ULONGLONG           modify_time;
} duplicatedata_upcall_args;

typedef struct __queryidmapinfo_upcall_args {
    ULONG                           outputformat;
    HANDLE                          outbuffer;
    ULONG                           outbuffersize;
    BOOLEAN                         buffer_overflow;
    ULONG                           returned_size;
} queryidmapinfo_upcall_args;

typedef struct __querydelegationinfo_upcall_args {
    ULONGLONG fsid_major;
    ULONGLONG fsid_minor;
    ULONGLONG fileid;
    ULONG deleg_type;
} querydelegationinfo_upcall_args;

typedef struct __requestdelegation_upcall_args {
    ULONG requested_type;
    ULONG deleg_type;
    ULONG why_no_delegation;
} requestdelegation_upcall_args;

typedef struct __setdaemondebuglevel_upcall_args {
    LONG debuglevel;
} setdaemondebuglevel_upcall_args;

typedef union __upcall_args {
    mount_upcall_args       mount;
    open_upcall_args        open;
    collapse_open_upcall_args   collapse_open;
    cleanup_fobx_upcall_args    cleanup_fobx;
    close_upcall_args       close;
    readwrite_upcall_args   rw;
    lock_upcall_args        lock;
    unlock_upcall_args      unlock;
    getattr_upcall_args     getattr;
    getexattr_upcall_args   getexattr;
    setattr_upcall_args     setattr;
    setexattr_upcall_args   setexattr;
    readdir_upcall_args     readdir;
    setreparse_upcall_args  setreparse;
    getreparse_upcall_args  getreparse;
    volume_upcall_args      volume;
    getacl_upcall_args      getacl;
    setacl_upcall_args      setacl;
    queryallocatedranges_upcall_args queryallocatedranges;
    setzerodata_upcall_args setzerodata;
    duplicatedata_upcall_args duplicatedata;
    queryidmapinfo_upcall_args queryidmapinfo;
    querydelegationinfo_upcall_args querydelegationinfo;
    requestdelegation_upcall_args requestdelegation;
    setdaemondebuglevel_upcall_args setdaemondebuglevel;
} upcall_args;

typedef enum _nfs41_opcodes nfs41_opcodes;

typedef struct __nfs41_upcall {
    KXID                    kxid;
    nfs41_opcodes           opcode;
    uint32_t                status;
    uint32_t                last_error;
    upcall_args             args;

    /*
     * |currentthread_token| - (Impersonation) thread token,
     * we use the idmapper to get the local and NFS server
     * uid+gid from this. Note that the PrimaryGroup of the token
     * can change based on newgrp(1)/sg(1) usafe.
     *
     * This should be |INVALID_HANDLE_VALUE| if the thread
     * has no impersonation token, as we use this for access
     * checking.
     */
    HANDLE                  currentthread_token;

    /* store referenced pointers with the upcall for
     * automatic dereferencing on upcall_cleanup();
     * see upcall_root_ref() and upcall_open_state_ref() */
    nfs41_root              *root_ref;
    nfs41_open_state        *state_ref;
} nfs41_upcall;


/* upcall operation interface */
typedef int (*upcall_parse_proc)(
    const unsigned char *restrict buffer,
    uint32_t length,
    nfs41_upcall *upcall);
typedef int (*upcall_handle_proc)(void*, nfs41_upcall*);
typedef int (*upcall_marshall_proc)(unsigned char* restrict,
    uint32_t*restrict,
    nfs41_upcall* restrict);
typedef void (*upcall_cancel_proc)(nfs41_upcall*);
typedef void (*upcall_cleanup_proc)(nfs41_upcall*);

typedef struct __nfs41_upcall_op {
    upcall_parse_proc       parse;
    upcall_handle_proc      handle;
    upcall_marshall_proc    marshall;
    upcall_cancel_proc      cancel;
    upcall_cleanup_proc     cleanup;
    size_t                  arg_size;
} nfs41_upcall_op;


/* upcall.c */
int upcall_parse(
    IN const unsigned char *restrict buffer,
    IN uint32_t length,
    OUT nfs41_upcall *upcall);

int upcall_handle(
    IN void *daemon_context,
    IN nfs41_upcall *upcall);

void upcall_marshall(
    IN nfs41_upcall *upcall,
    OUT unsigned char *buffer,
    IN uint32_t length,
    OUT uint32_t *length_out);

void upcall_cancel(
    IN nfs41_upcall *upcall);

void upcall_cleanup(
    IN nfs41_upcall *upcall);

#endif /* !__NFS41_DAEMON_UPCALL_H__ */
