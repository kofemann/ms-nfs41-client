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

#ifndef _NFS41SYS_DRIVER_H_
#define _NFS41SYS_DRIVER_H_ 1

#include "nfs_ea.h"

typedef enum _nfs41_opcodes nfs41_opcodes;

#include <intrin.h>

/*
 * Force inlining of |memcpy()| for up-/downcall buffers
 */
#if defined(__clang__)
#define UPDOWNCALL_MEMCPY(dst, src, len) \
    (void)__builtin_memcpy((dst), (src), (len))
#elif defined(_MSC_VER)
#if defined(_M_IX86) || defined(_M_X64)
#pragma intrinsic(__movsb)
#define UPDOWNCALL_MEMCPY(dst, src, len) \
    __movsb((void *)(dst), (const void *)(src), (len))
#elif defined(_M_ARM) || defined(_M_ARM64)
#pragma intrinsic(memcpy)
#define UPDOWNCALL_MEMCPY(dst, src, len) \
    (void)memcpy((dst), (src), (len))
#else
#error Unsupported architecture
#endif
#else
#error Compiler not supported yet
#endif

#if (NTDDI_VERSION >= NTDDI_WIN10_VB)
#define EXALLOCATEPOOLWITHTAG_DEPRECATED 1
#endif /* (NTDDI_VERSION >= NTDDI_WIN10_VB) */

#ifdef EXALLOCATEPOOLWITHTAG_DEPRECATED
/*
 * Workaround for WDK11 issue: |ExAllocatePoolWithTag()| is
 * deprecated ('warning C4996: 'ExAllocatePoolWithTag':"
 * ExAllocatePoolWithTag is deprecated, use ExAllocatePool2.')
 * but |RxAllocatePoolWithTag()| is still mapped to
 * |ExAllocatePoolWithTag()|
 */
#undef RxAllocatePoolWithTag
#define RXALLOCATEPOOL_DEFAULT_ALLOCATEPOOL2FLAGS \
    (POOL_FLAG_UNINITIALIZED|POOL_FLAG_CACHE_ALIGNED)

#define RxAllocatePoolWithTag(rxallocpool, numbytes, tag) \
    ExAllocatePool2((( \
            ((rxallocpool) == PagedPool)?POOL_FLAG_PAGED: \
                (((rxallocpool) == NonPagedPoolNx)? \
                    POOL_FLAG_NON_PAGED:POOL_FLAG_NON_PAGED_EXECUTE)) | \
            RXALLOCATEPOOL_DEFAULT_ALLOCATEPOOL2FLAGS), \
        (numbytes), (tag))
#endif /* EXALLOCATEPOOLWITHTAG_DEPRECATED */

#define DECLARE_CONST_ANSI_STRING(_var, _string) \
    const CHAR _var ## _buffer[] = _string; \
    const ANSI_STRING _var = { sizeof(_string) - sizeof(CHAR), \
        sizeof(_string), (PCH) _var ## _buffer }

#define DECLARE_EXTERN_CONST_ANSI_STRING(_var) \
    extern const CHAR _var ## _buffer[]; \
    extern const ANSI_STRING _var;

#if _MSC_VER >= 1900
/*
 * gisburn: VS22 chokes on the original define for
 * |DECLARE_CONST_UNICODE_STRING|, so we use one
 * without the offending stuff
 */
#undef DECLARE_CONST_UNICODE_STRING
#define DECLARE_CONST_UNICODE_STRING(_var, _string) \
	const WCHAR _var ## _buffer[] = _string; \
	const UNICODE_STRING _var = { sizeof(_string) - sizeof(WCHAR), sizeof(_string), (PWCH) _var ## _buffer }
#endif /* _MSC_VER >= 1900 */

#define DECLARE_EXTERN_DECLARE_CONST_UNICODE_STRING(_var) \
    extern const WCHAR _var ## _buffer[]; \
    extern const UNICODE_STRING _var;


#ifdef ENABLE_TIMINGS
typedef struct __nfs41_timings {
    LONG tops, sops;
    LONGLONG ticks, size;
} nfs41_timings;
#endif /* ENABLE_TIMINGS */

/* Windows SMB driver also uses |IO_NETWORK_INCREMENT| */
#define IO_NFS41FS_INCREMENT IO_NETWORK_INCREMENT

#define DISABLE_CACHING 0
#define ENABLE_READ_CACHING 1
#define ENABLE_WRITE_CACHING 2
#define ENABLE_READWRITE_CACHING 3

#define NFS41_MM_POOLTAG        ('nfs4')
#define NFS41_MM_POOLTAG_ACL    ('acls')
#define NFS41_MM_POOLTAG_MOUNT  ('mnts')
#define NFS41_MM_POOLTAG_OPEN   ('open')
#define NFS41_MM_POOLTAG_UP     ('upca')
#define NFS41_MM_POOLTAG_DOWN   ('down')
#define NFS41_MM_VOLUME_CACHE   ('volc')
#define NFS41_MM_REPARSE_BUFFER ('repb')


DECLARE_EXTERN_DECLARE_CONST_UNICODE_STRING(AUTH_NONE_NAME);
DECLARE_EXTERN_DECLARE_CONST_UNICODE_STRING(AUTH_SYS_NAME);
DECLARE_EXTERN_DECLARE_CONST_UNICODE_STRING(AUTHGSS_KRB5_NAME);
DECLARE_EXTERN_DECLARE_CONST_UNICODE_STRING(AUTHGSS_KRB5I_NAME);
DECLARE_EXTERN_DECLARE_CONST_UNICODE_STRING(AUTHGSS_KRB5P_NAME);
DECLARE_EXTERN_DECLARE_CONST_UNICODE_STRING(SLASH);
DECLARE_EXTERN_DECLARE_CONST_UNICODE_STRING(EMPTY_STRING);
DECLARE_EXTERN_DECLARE_CONST_UNICODE_STRING(NetRootIpc);

DECLARE_EXTERN_CONST_ANSI_STRING(NfsV3Attributes);
DECLARE_EXTERN_CONST_ANSI_STRING(NfsSymlinkTargetName);
DECLARE_EXTERN_CONST_ANSI_STRING(NfsActOnLink);


#define RELATIVE(wait) (-(wait))
#define NANOSECONDS(nanos) (((signed __int64)(nanos)) / 100LL)
#define MICROSECONDS(micros) (((signed __int64)(micros)) * NANOSECONDS(1000LL))
#define MILLISECONDS(milli) (((signed __int64)(milli)) * MICROSECONDS(1000LL))
#define SECONDS(seconds) (((signed __int64)(seconds)) * MILLISECONDS(1000LL))

typedef enum _nfs41_updowncall_state {
    NFS41_WAITING_FOR_UPCALL,
    NFS41_WAITING_FOR_DOWNCALL,
    NFS41_DONE_PROCESSING,
    NFS41_NOT_WAITING
} nfs41_updowncall_state;

/* Used for downcall processing */
typedef struct _updowncall_entry_header {
    KXID kxid;
    nfs41_opcodes opcode;
    NTSTATUS status;
#undef errno
    DWORD errno;
} updowncall_entry_header;

typedef struct _updowncall_entry {
    DWORD version;
    updowncall_entry_header; /* anon */
    volatile LONG timeout_secs;
    nfs41_updowncall_state state;
    FAST_MUTEX lock;
    LIST_ENTRY next;
    KEVENT cond;
    BOOLEAN async_op;
    SECURITY_CLIENT_CONTEXT sec_ctx;
    PSECURITY_CLIENT_CONTEXT psec_ctx;
    /*
     * Refcount client token during lifetime of this |updowncall_entry|
     * to avoid crashes during |SeImpersonateClientEx()| if the
     * calling thread disappears.
     */
    PVOID psec_ctx_clienttoken;
    HANDLE open_state;
    HANDLE session;
    PUNICODE_STRING filename;
    ULONGLONG changeattr;
    union {
        struct {
            LONG debuglevel;
        } SetDaemonDebugLevel;
        struct {
            PUNICODE_STRING srv_name; /* hostname, or hostname@port */
            PUNICODE_STRING root;
            NFS41_FILE_FS_ATTRIBUTE_INFORMATION *FsAttrs;
            DWORD sec_flavor;
            DWORD rsize;
            DWORD wsize;
            DWORD lease_time;
            DWORD use_nfspubfh;
#ifdef NFS41_DRIVER_MOUNT_UNCTAGNUMS
            DWORD unctagnum;
#endif /* NFS41_DRIVER_MOUNT_UNCTAGNUMS */
            DWORD nocache;
            DWORD write_thru;
            DWORD nfsvers;
        } Mount;
        struct {
            PMDL MdlAddress;
            ULONGLONG offset;
            PVOID buf;
            ULONG buf_len;
            PRX_CONTEXT rxcontext;
        } ReadWrite;
        struct {
            LONGLONG offset;
            LONGLONG length;
            BOOLEAN exclusive;
            BOOLEAN blocking;
        } Lock;
        struct {
            USHORT lowio_operation;
            ULONG count;
            LOWIO_LOCK_LIST locks;
        } Unlock;
        struct {
            FILE_BASIC_INFORMATION binfo;
            FILE_STANDARD_INFORMATION sinfo;
            ULONGLONG fileid;
            ULONGLONG fsid_major, fsid_minor;
            UNICODE_STRING symlink;
            tristate_bool is_caseinsensitive_volume;
            BOOLEAN isvolumemntpt;
            ULONG access_mask;
            ULONG access_mode;
            ULONG attrs;
            ULONG copts;
#ifdef NFS41_DRIVER_ALLOW_CREATEFILE_ACLS
            ULONG SdLength;
            PSECURITY_DESCRIPTOR SdBuffer;
#endif /* NFS41_DRIVER_ALLOW_CREATEFILE_ACLS */
            ULONG disp;
            LONG open_owner_id;
            UINT32 mode;
#ifdef NFS41_DRIVER_FEATURE_LOCAL_UIDGID_IN_NFSV3ATTRIBUTES
            /* |local_uid| - |FATTR4_OWNER| idmapped into local uid */
            DWORD local_uid;
            /* |local_gid| - |FATTR4_OWNER_GROUP| idmapped into local gid */
            DWORD local_gid;
#endif /* NFS41_DRIVER_FEATURE_LOCAL_UIDGID_IN_NFSV3ATTRIBUTES */
            HANDLE srv_open;
            HANDLE fobx;
            DWORD want_deleg;
            DWORD deleg_type;
            BOOLEAN symlink_embedded;
            nfs41_sysop_open_symlinktarget_type symlinktarget_type;
            PMDL EaMdl;
            PVOID EaBuffer;
        } Open;
        struct {
            HANDLE srv_open;
            HANDLE fobx;
        } CollapseOpen;
        struct {
            HANDLE srv_open;
            HANDLE fobx;
        } CleanupFobx;
        struct {
            HANDLE srv_open;
            BOOLEAN remove;
            BOOLEAN renamed;
        } Close;
        struct {
            PUNICODE_STRING filter;
            FILE_INFORMATION_CLASS InfoClass;
            BOOLEAN restart_scan;
            BOOLEAN return_single;
            BOOLEAN initial_query;
            PMDL mdl;
            PVOID mdl_buf;
            PVOID buf;
            ULONG buf_len;
        } QueryFile;
        struct {
            FILE_INFORMATION_CLASS InfoClass;
            PVOID buf;
            ULONG buf_len;
#ifdef NFS41_DRIVER_MARK_OVERWRITTEN_LINKRENAME_DST_PATH_SRVOPEN_AS_STALE
            struct {
                BOOLEAN path_replaced;
                USHORT path_len; /* Path len in UTF-8 bytes */
                UNICODE_STRING path; /* wchar_t buffer converted from UTF-8 */
            } linkrename_stale_dst;
#endif /* NFS41_DRIVER_MARK_OVERWRITTEN_LINKRENAME_DST_PATH_SRVOPEN_AS_STALE */
        } SetFile;
        struct {
            UINT32 mode;
            PVOID buf;
            ULONG buf_len;
        } SetEa;
        struct {
            PVOID EaList;
            ULONG EaListLength;
            ULONG Overflow;
            ULONG EaIndex;
            BOOLEAN ReturnSingleEntry;
            BOOLEAN RestartScan;
            PVOID buf;
            ULONG buf_len;
        } QueryEa;
        struct {
            USHORT reparsebufferlen;
            void *reparsebuffer;
        } SetReparse;
        struct {
            PVOID reparsebuffer;
            USHORT reparsebufferlen;
        } GetReparse;
        struct {
            FS_INFORMATION_CLASS query;
            PVOID buf;
            ULONG buf_len;
        } Volume;
        struct {
            SECURITY_INFORMATION query_secinfo;
            UINT32 mode;
            PVOID buf;
            ULONG buf_len;
        } Acl;
        struct {
            FILE_ALLOCATED_RANGE_BUFFER inrange;
            PMDL BufferMdl;
            ULONG BufferSize;
            PVOID Buffer;
            BOOLEAN buffer_overflow;
            ULONG returned_size;
        } QueryAllocatedRanges;
        struct {
            ULONG OutputFormat;
            PMDL BufferMdl;
            ULONG BufferSize;
            PVOID Buffer;
            BOOLEAN buffer_overflow;
            ULONG returned_size;
        } QueryIdmapInfo;
        struct {
            ULONGLONG fsid_major;
            ULONGLONG fsid_minor;
            ULONGLONG fileid;
            ULONG deleg_type;
        } QueryDelegationInfo;
        struct {
            ULONG requested_type;
            ULONG deleg_type;
            ULONG why_no_delegation;
        } RequestDelegation;
        struct {
            FILE_ZERO_DATA_INFORMATION setzerodata;
        } SetZeroData;
        struct {
            void        *src_state;
            LONGLONG    srcfileoffset;
            LONGLONG    destfileoffset;
            LONGLONG    bytecount;
            ULONGLONG   file_size;
            ULONGLONG   space_used;
            UINT32      mode;
            ULONGLONG   modify_time;
        } DuplicateData;
    } u;

} nfs41_updowncall_entry;

typedef struct _updowncall_list {
    FAST_MUTEX lock;
    LIST_ENTRY head;
} nfs41_updowncall_list;


#define SERVER_NAME_BUFFER_SIZE         1024
#define MOUNT_CONFIG_RW_SIZE_MIN        8192
#define MOUNT_CONFIG_RW_SIZE_DEFAULT    (4*1024*1024)
#define MOUNT_CONFIG_RW_SIZE_MAX        (16*1024*1024)
#define MAX_SEC_FLAVOR_LEN              12
/*
 * |UPCALL_TIMEOUT_DEFAULT| - timeout for a upcall/downcall
 *
 * Currently 90+10 seconds, based on the following timeouts:
 * +--------------+-----------+-----------+-------------------------+
 * |NFSv4.1 server| Lease     | Grace     | Practical reboot limit  |
 * +--------------+-----------+-----------+-------------------------+
 * | Linux 6.6    | 90sec     | 90sec     | About 90sec             |
 * | FreeBSD 16   | 60sec     | >60sec    | About 60sec             |
 * | Solaris 11.4 | 90sec     | 90sec     | About 90sec             |
 * | Illumos      | 90sec     | 90sec     | About 90sec             |
 * | NFS-Ganesha  | 60sec     | 90sec     | 60sec; reclaim to 90sec |
 * +--------------+-----------+-----------+-------------------------+
 */
#define UPCALL_TIMEOUT_DEFAULT          (90+10)  /* in seconds */

typedef struct _NFS41_MOUNT_CREATEMODE {
    BOOLEAN use_nfsv3attrsea_mode;
    UINT32 mode;
} NFS41_MOUNT_CREATEMODE;

typedef struct _NFS41_MOUNT_CONFIG {
    BOOLEAN use_nfspubfh;
#ifdef NFS41_DRIVER_MOUNT_UNCTAGNUMS
    DWORD unctagnum;
#endif /* NFS41_DRIVER_MOUNT_UNCTAGNUMS */
    DWORD nfsvers;
    DWORD ReadSize;
    DWORD WriteSize;
    BOOLEAN ReadOnly;
    BOOLEAN write_thru;
    BOOLEAN nocache;
#ifdef NFS41_DRIVER_COLLAPSEOPEN
    BOOLEAN srvopencollapse;
#endif /* NFS41_DRIVER_COLLAPSEOPEN */
    WCHAR srv_buffer[SERVER_NAME_BUFFER_SIZE];
    UNICODE_STRING SrvName; /* hostname, or hostname@port */
    WCHAR mntpt_buffer[NFS41_SYS_MAX_PATH_LEN];
    UNICODE_STRING MntPt;
    WCHAR sec_flavor_buffer[MAX_SEC_FLAVOR_LEN];
    UNICODE_STRING SecFlavor;
    DWORD timeout;
    NFS41_MOUNT_CREATEMODE dir_createmode;
    NFS41_MOUNT_CREATEMODE file_createmode;
} NFS41_MOUNT_CONFIG, *PNFS41_MOUNT_CONFIG;

typedef struct _nfs41_mount_entry {
    LIST_ENTRY next;
    LUID logonid;
    HANDLE session;
    LONG ref_count;
    NFS41_MOUNT_CONFIG Config;
} nfs41_mount_entry;

typedef struct _nfs41_mount_list {
    FAST_MUTEX  lock;
    LIST_ENTRY  head;
} nfs41_mount_list;

#define nfs41_AddEntry(lock,list,pEntry)                    \
            { \
            ExAcquireFastMutexUnsafe(&(lock));              \
            InsertTailList(&(list).head, &(pEntry)->next);  \
            ExReleaseFastMutexUnsafe(&(lock));              \
            }
#define nfs41_RemoveFirst(lock,list,pEntry)                 \
            { \
            ExAcquireFastMutexUnsafe(&(lock));              \
            (pEntry) = (IsListEmpty(&(list).head)           \
            ? NULL                                          \
            : RemoveHeadList(&(list).head));                \
            ExReleaseFastMutexUnsafe(&(lock));              \
            }
#define nfs41_RemoveEntry(lock,pEntry)                      \
            { \
            ExAcquireFastMutexUnsafe(&(lock));              \
            RemoveEntryList(&(pEntry)->next);               \
            ExReleaseFastMutexUnsafe(&(lock));              \
            }
#define nfs41_IsListEmpty(lock,list,flag)                   \
            { \
            ExAcquireFastMutexUnsafe(&(lock));              \
            (flag) = IsListEmpty(&(list).head);             \
            ExReleaseFastMutexUnsafe(&(lock));              \
            }
#define nfs41_GetFirstEntry(lock,list,pEntry)               \
            { \
            ExAcquireFastMutexUnsafe(&(lock));              \
            (pEntry) = (IsListEmpty(&(list).head)           \
             ? NULL                                         \
             : (nfs41_updowncall_entry *)                   \
               (CONTAINING_RECORD((list).head.Flink,        \
                                  nfs41_updowncall_entry,   \
                                  next)));                  \
            ExReleaseFastMutexUnsafe(&(lock));              \
            }
#define nfs41_GetFirstMountEntry(lock,list,pEntry)          \
            { \
            ExAcquireFastMutexUnsafe(&(lock));              \
            (pEntry) = (IsListEmpty(&(list).head)           \
             ? NULL                                         \
             : (nfs41_mount_entry *)                        \
               (CONTAINING_RECORD((list).head.Flink,        \
                                  nfs41_mount_entry,        \
                                  next)));                  \
            ExReleaseFastMutexUnsafe(&(lock));              \
            }


typedef struct _NFS41_NETROOT_EXTENSION {
    DWORD                   nfs41d_version;
    BOOLEAN                 mounts_init;
    nfs41_mount_list        mounts;
} NFS41_NETROOT_EXTENSION, *PNFS41_NETROOT_EXTENSION;
#define NFS41GetNetRootExtension(pNetRoot)      \
        (((pNetRoot) == NULL) ? NULL :          \
        (PNFS41_NETROOT_EXTENSION)((pNetRoot)->Context))

#ifdef NFS41_DRIVER_VOLUME_QUERY_CACHE
#define NFS41_VOLUME_QUERY_CACHE_TTL_SECONDS 10ULL

typedef struct _NFS41_VOLUME_QUERY_CACHE_VALUE {
    PVOID data;
    size_t size;
    ULONGLONG time_to_live;
} NFS41_VOLUME_QUERY_CACHE_VALUE, *PNFS41_VOLUME_QUERY_CACHE_VALUE;

/*
 * |NFS41_VOLUME_QUERY_CACHE_FSID_ENTRY| - One vnetroot might span multiple
 * NFS filesystems with different properties, therefore we need
 * an entry per fsid.
 */
typedef struct _NFS41_VOLUME_QUERY_CACHE_FSID_ENTRY {
    LIST_ENTRY next;
    ULONGLONG fsid_major;
    ULONGLONG fsid_minor;
    NFS41_VOLUME_QUERY_CACHE_VALUE values[FileFsMaximumInformation];
} NFS41_VOLUME_QUERY_CACHE_FSID_ENTRY, *PNFS41_VOLUME_QUERY_CACHE_FSID_ENTRY;
#endif /* NFS41_DRIVER_VOLUME_QUERY_CACHE */

typedef struct _NFS41_V_NET_ROOT_EXTENSION {
    HANDLE                  session;
    NFS41_FILE_FS_ATTRIBUTE_INFORMATION FsAttrs;
    DWORD                   sec_flavor;
    DWORD                   timeout;
    NFS41_MOUNT_CREATEMODE  dir_createmode;
    NFS41_MOUNT_CREATEMODE  file_createmode;
    WCHAR                   mntpt_buffer[NFS41_SYS_MAX_PATH_LEN];
    UNICODE_STRING          MntPt;
#ifdef NFS41_DRIVER_MOUNT_UNCTAGNUMS
    DWORD                   unctagnum;
#endif /* NFS41_DRIVER_MOUNT_UNCTAGNUMS */
    DWORD                   nfsvers;
    BOOLEAN                 read_only;
    BOOLEAN                 write_thru;
    BOOLEAN                 nocache;
#ifdef NFS41_DRIVER_VOLUME_QUERY_CACHE
    struct {
        FAST_MUTEX lock;
        LIST_ENTRY entries;
        BOOLEAN initialised;
    } volumequerycache;
#endif /* NFS41_DRIVER_VOLUME_QUERY_CACHE */
#ifdef NFS41_DRIVER_COLLAPSEOPEN
    BOOLEAN                 srvopencollapse;
#endif /* NFS41_DRIVER_COLLAPSEOPEN */
} NFS41_V_NET_ROOT_EXTENSION, *PNFS41_V_NET_ROOT_EXTENSION;
#define NFS41GetVNetRootExtension(pVNetRoot)      \
        (((pVNetRoot) == NULL) ? NULL :           \
        (PNFS41_V_NET_ROOT_EXTENSION)((pVNetRoot)->Context))

typedef struct _NFS41_FCB {
    BOOLEAN                 initialised;
    LONG                    WriteOnlySrvOpenCount;
    FILE_BASIC_INFORMATION  BasicInfo;
    FILE_STANDARD_INFORMATION StandardInfo;
    ULONGLONG               fileid;
    ULONGLONG               fsid_major, fsid_minor;
    BOOLEAN                 Renamed;
    BOOLEAN                 DeletePending;
    UINT32                   mode;
#ifdef NFS41_DRIVER_FEATURE_LOCAL_UIDGID_IN_NFSV3ATTRIBUTES
    /* |local_uid| - |FATTR4_OWNER| idmapped into local uid */
    DWORD                   local_uid;
    /* |local_gid| - |FATTR4_OWNER_GROUP| idmapped into local gid */
    DWORD                   local_gid;
#endif /* NFS41_DRIVER_FEATURE_LOCAL_UIDGID_IN_NFSV3ATTRIBUTES */
    struct {
        FAST_MUTEX lock;
        PVOID data;
        DWORD data_len;
        SECURITY_INFORMATION secinfo;
        LARGE_INTEGER time;
    } aclcache;
    ULONGLONG               changeattr;
} NFS41_FCB, *PNFS41_FCB;
#define NFS41GetFcbExtension(pFcb)      \
        (((pFcb) == NULL) ? NULL : (PNFS41_FCB)((pFcb)->Context))

typedef struct _NFS41_SRV_OPEN {
    BOOLEAN         initialised;
    BOOLEAN         write_only;
#ifdef NFS41_DRIVER_MARK_OVERWRITTEN_LINKRENAME_DST_PATH_SRVOPEN_AS_STALE
    BOOLEAN                 stale;
#endif /* NFS41_DRIVER_MARK_OVERWRITTEN_LINKRENAME_DST_PATH_SRVOPEN_AS_STALE */

    /*
     * |sec_ctx| must be per |SRV_OPEN| to handle newgrp()/|setgid()|
     * support. But this only works if we prevent |SRV_OPEN| collapsing
     * if the PrimaryGroups of the SRV_OPENs are not the same
     */
    SECURITY_CLIENT_CONTEXT sec_ctx;
    HANDLE          nfs41_open_state;
    ULONG           want_deleg;
    nfs41_open_delegation_type deleg_type;
    BOOLEAN         write_thru;
    BOOLEAN         nocache;
#ifdef WINBUG_NO_COLLAPSE_IF_PRIMARYGROUPS_DIFFER
    /*
     * |open_pg_sidbuff| - Note that buffers with SID values must be 16byte
     * aligned on Windows 10/32bit
     */
#if defined(_MSC_VER)
    /* Visual Studio */
    __declspec(align(16)) char open_pg_sidbuff[MAX_SID_BUFFER_SIZE];
#elif defined(__clang__)
    /* clang */
    char open_pg_sidbuff[MAX_SID_BUFFER_SIZE] __attribute__((aligned(16)));
#else
#error Compiler not supported yet
#endif /* |_MSC_VER| */

    /* |open_pg_sid| - PrimaryGroup SID used for opening this NFS handle */
    PSID            open_pg_sid;
#endif /* WINBUG_NO_COLLAPSE_IF_PRIMARYGROUPS_DIFFER */
} NFS41_SRV_OPEN, *PNFS41_SRV_OPEN;
#define NFS41GetSrvOpenExtension(pSrvOpen)  \
        (((pSrvOpen) == NULL) ? NULL : (PNFS41_SRV_OPEN)((pSrvOpen)->Context))

typedef struct _NFS41_FOBX {
    BOOLEAN write_thru;
    BOOLEAN nocache;
} NFS41_FOBX, *PNFS41_FOBX;
#define NFS41GetFobxExtension(pFobx)  \
        (((pFobx) == NULL) ? NULL : (PNFS41_FOBX)((pFobx)->Context))

typedef struct _NFS41_SERVER_ENTRY {
    PMRX_SRV_CALL                 pRdbssSrvCall;
    WCHAR                         NameBuffer[SERVER_NAME_BUFFER_SIZE];
    UNICODE_STRING                Name;             // the server name.
} NFS41_SERVER_ENTRY, *PNFS41_SERVER_ENTRY;

typedef struct _nfs41_offloadcontext_list {
    FAST_MUTEX lock;
    LIST_ENTRY head;
} nfs41_offloadcontext_list;

typedef struct _NFS41_DEVICE_EXTENSION {
    PRDBSS_DEVICE_OBJECT    DeviceObject;
    HANDLE                  SharedMemorySection;
    DWORD                   nfs41d_version;
    KEVENT                  upcallEvent;
    nfs41_updowncall_list   upcalllist;
    nfs41_updowncall_list   downcalllist;
    KXID                    kxid;
    LONG                    open_owner_id;
    LARGE_INTEGER           unix_time_diff;
    nfs41_init_driver_state init_state;
    nfs41_start_driver_state start_state;
#ifdef USE_LOOKASIDELISTEX_FOR_UPDOWNCALLENTRY_MEM
    LOOKASIDE_LIST_EX       upcall_lookasidelist;
#endif /* USE_LOOKASIDELISTEX_FOR_UPDOWNCALLENTRY_MEM */
#ifdef ENABLE_TIMINGS
    struct {
        nfs41_timings lookup;
        nfs41_timings readdir;
        nfs41_timings open;
        nfs41_timings close;
        nfs41_timings getattr;
        nfs41_timings setattr;
        nfs41_timings getacl;
        nfs41_timings setacl;
        nfs41_timings volume;
        nfs41_timings read;
        nfs41_timings write;
        nfs41_timings lock;
        nfs41_timings unlock;
        nfs41_timings setexattr;
        nfs41_timings getexattr;
    } timings;
#endif /* ENABLE_TIMINGS */
    nfs41_offloadcontext_list offloadcontextlist;
} NFS41_DEVICE_EXTENSION, *PNFS41_DEVICE_EXTENSION;

#define NFS41GetDeviceExtension(DeviceObject)        \
    ((PNFS41_DEVICE_EXTENSION) \
        (((PBYTE)(DeviceObject)) + sizeof(RDBSS_DEVICE_OBJECT)))
#define NFS41GetDeviceExtensionFromRxContext(RxContext) \
    NFS41GetDeviceExtension((RxContext)->RxDeviceObject)
#define NFS41GetDeviceExtensionFromIrp(Irp)             \
    NFS41GetDeviceExtension(                            \
        IoGetCurrentIrpStackLocation((Irp))->DeviceObject)

#define RDR_NULL_STATE  0
#define RDR_UNLOADED    1
#define RDR_UNLOADING   2
#define RDR_LOADING     3
#define RDR_LOADED      4
#define RDR_STOPPED     5
#define RDR_STOPPING    6
#define RDR_STARTING    7
#define RDR_STARTED     8

/*
 * Assume network speed is 10MB/s (100base-T ethernet, lowest common
 * denominator which we support) plus disk speed is 10MB/s so add
 * time to transfer requested bytes over the network and read from
 * disk.
 * FIXME: What about ssh-tunneled NFSv4 mounts - should this be a
 * tuneable/mount option ?
 */
#define EXTRA_TIMEOUT_PER_BYTE(size) ((2LL * (size)) / (10*1024*1024LL))

#ifdef NFS41_DRIVER_SYSTEM_LUID_MOUNTS_ARE_GLOBAL
extern const LUID SystemLuid;
#endif /* NFS41_DRIVER_SYSTEM_LUID_MOUNTS_ARE_GLOBAL */

/*
 * Global r/w variables
 */
extern PRDBSS_DEVICE_OBJECT nfs41_dev;


/* Prototypes */
NTSTATUS map_mount_errors(
    DWORD status);
NTSTATUS map_sec_flavor(
    IN PUNICODE_STRING sec_flavor_name,
    OUT PDWORD sec_flavor);
NTSTATUS map_open_errors(
    DWORD status,
    USHORT len);
NTSTATUS map_close_errors(
    DWORD status);
NTSTATUS map_querydir_errors(
    DWORD status);
NTSTATUS map_volume_errors(
    DWORD status);
NTSTATUS map_setea_error(
    DWORD error);
NTSTATUS map_query_acl_error(
    DWORD error);
NTSTATUS map_queryfile_error(
    DWORD error);
NTSTATUS map_setfile_error(
    DWORD error);
NTSTATUS map_readwrite_errors(DWORD status);
NTSTATUS map_lock_errors(
    DWORD status);
NTSTATUS map_reparse_errors(
    NTSTATUS status);

/* nfs41sys_acl.c */
NTSTATUS marshal_nfs41_getacl(
    nfs41_updowncall_entry *entry,
    unsigned char *buf,
    ULONG buf_len,
    ULONG *len);
NTSTATUS marshal_nfs41_setacl(
    nfs41_updowncall_entry *entry,
    unsigned char *buf,
    ULONG buf_len,
    ULONG *len);
NTSTATUS unmarshal_nfs41_getacl(
    nfs41_updowncall_entry *cur,
    const unsigned char *restrict *restrict buf);
NTSTATUS unmarshal_nfs41_setacl(
    nfs41_updowncall_entry *cur,
    const unsigned char *restrict *restrict buf);
NTSTATUS nfs41_QuerySecurityInformation(
    IN OUT PRX_CONTEXT RxContext);
NTSTATUS nfs41_SetSecurityInformation(
    IN OUT PRX_CONTEXT RxContext);

/* nfs41sys_dir.c */
NTSTATUS marshal_nfs41_dirquery(
    nfs41_updowncall_entry *entry,
    unsigned char *buf,
    ULONG buf_len,
    ULONG *len);
NTSTATUS unmarshal_nfs41_dirquery(
    nfs41_updowncall_entry *cur,
    const unsigned char *restrict *restrict buf);
void print_debug_filedirquery_header(
    PRX_CONTEXT RxContext);
NTSTATUS check_nfs41_dirquery_args(
    IN PRX_CONTEXT RxContext);
NTSTATUS nfs41_QueryDirectory(
    IN OUT PRX_CONTEXT RxContext);

/* nfs41sys_driver.c */
NTSTATUS marshal_nfs41_shutdown(
    nfs41_updowncall_entry *entry,
    unsigned char *buf,
    ULONG buf_len,
    ULONG *len);
NTSTATUS marshal_nfs41_set_daemon_debuglevel(
    nfs41_updowncall_entry *entry,
    unsigned char *buf,
    ULONG buf_len,
    ULONG *len);
#ifdef DEBUG_OPENFILES
void print_open_files_netroot(
    IN OUT PNET_ROOT NetRoot);
#endif /* DEBUG_OPENFILES */

/* nfs41sys_ea.c */
NTSTATUS marshal_nfs41_easet(
    nfs41_updowncall_entry *entry,
    unsigned char *buf,
    ULONG buf_len,
    ULONG *len);
NTSTATUS marshal_nfs41_eaget(
    nfs41_updowncall_entry *entry,
    unsigned char *buf,
    ULONG buf_len,
    ULONG *len);
void unmarshal_nfs41_eaget(
    nfs41_updowncall_entry *cur,
    const unsigned char *restrict *restrict buf);
NTSTATUS nfs41_SetEaInformation(
    IN OUT PRX_CONTEXT RxContext);
NTSTATUS nfs41_QueryEaInformation(
    IN OUT PRX_CONTEXT RxContext);

/* nfs41sys_fsctl.c */
NTSTATUS nfs41_FsCtl(
    IN OUT PRX_CONTEXT RxContext);
NTSTATUS marshal_nfs41_queryallocatedranges(
    nfs41_updowncall_entry *entry,
    unsigned char *buf,
    ULONG buf_len,
    ULONG *len);
NTSTATUS unmarshal_nfs41_queryallocatedranges(
    nfs41_updowncall_entry *cur,
    const unsigned char *restrict *restrict buf);
NTSTATUS marshal_nfs41_setzerodata(
    nfs41_updowncall_entry *entry,
    unsigned char *buf,
    ULONG buf_len,
    ULONG *len);
NTSTATUS unmarshal_nfs41_setzerodata(
    nfs41_updowncall_entry *cur,
    const unsigned char *restrict *restrict buf);
NTSTATUS marshal_nfs41_duplicatedata(
    nfs41_updowncall_entry *entry,
    unsigned char *buf,
    ULONG buf_len,
    ULONG *len);
NTSTATUS unmarshal_nfs41_duplicatedata(
    nfs41_updowncall_entry *cur,
    const unsigned char *restrict *restrict buf);
void nfs41_remove_offloadcontext_for_srvopen(
    IN PNFS41_DEVICE_EXTENSION restrict DevExt,
    IN PMRX_SRV_OPEN pSrvopen);
NTSTATUS marshal_nfs41_queryidmapinfo(
    nfs41_updowncall_entry *entry,
    unsigned char *buf,
    ULONG buf_len,
    ULONG *len);
NTSTATUS unmarshal_nfs41_queryidmapinfo(
    nfs41_updowncall_entry *cur,
    const unsigned char *restrict *restrict buf);
NTSTATUS marshal_nfs41_querydelegationinfo(
    nfs41_updowncall_entry *entry,
    unsigned char *buf,
    ULONG buf_len,
    ULONG *len);
NTSTATUS unmarshal_nfs41_querydelegationinfo(
    nfs41_updowncall_entry *cur,
    const unsigned char *restrict *restrict buf);
NTSTATUS marshal_nfs41_requestdelegation(
    nfs41_updowncall_entry *entry,
    unsigned char *buf,
    ULONG buf_len,
    ULONG *len);
NTSTATUS unmarshal_nfs41_requestdelegation(
    nfs41_updowncall_entry *cur,
    const unsigned char *restrict *restrict buf);

/* nfs41sys_ioctl.c */
NTSTATUS nfs41_IoCtl(
    IN OUT PRX_CONTEXT RxContext);

/* nfs41sys_lock.c */
NTSTATUS marshal_nfs41_lock(
    nfs41_updowncall_entry *entry,
    unsigned char *buf,
    ULONG buf_len,
    ULONG *len);
NTSTATUS marshal_nfs41_unlock(
    nfs41_updowncall_entry *entry,
    unsigned char *buf,
    ULONG buf_len,
    ULONG *len);
NTSTATUS nfs41_IsLockRealizable(
    IN OUT PMRX_FCB pFcb,
    IN PLARGE_INTEGER  ByteOffset,
    IN PLARGE_INTEGER  Length,
    IN ULONG  LowIoLockFlags);
NTSTATUS nfs41_Lock(
    IN OUT PRX_CONTEXT RxContext);
NTSTATUS nfs41_Unlock(
    IN OUT PRX_CONTEXT RxContext);

/* nfs41sys_mount.c */
void copy_nfs41_mount_config(NFS41_MOUNT_CONFIG *dest,
    NFS41_MOUNT_CONFIG *src);
NTSTATUS marshal_nfs41_mount(
    nfs41_updowncall_entry *entry,
    unsigned char *buf,
    ULONG buf_len,
    ULONG *len);
NTSTATUS marshal_nfs41_unmount(
    nfs41_updowncall_entry *entry,
    unsigned char *buf,
    ULONG buf_len,
    ULONG *len);
void unmarshal_nfs41_mount(
    nfs41_updowncall_entry *cur,
    const unsigned char *restrict *restrict buf);
NTSTATUS nfs41_unmount(
    PNFS41_DEVICE_EXTENSION restrict DevExt,
    HANDLE session,
    DWORD version,
    DWORD timeout);
NTSTATUS nfs41_mount(
    PNFS41_DEVICE_EXTENSION restrict DevExt,
    PNFS41_MOUNT_CONFIG config,
    DWORD sec_flavor,
    PHANDLE session,
    DWORD *version,
    NFS41_FILE_FS_ATTRIBUTE_INFORMATION *FsAttrs);
void nfs41_MountConfig_InitDefaults(
    OUT PNFS41_MOUNT_CONFIG Config);
NTSTATUS nfs41_MountConfig_ParseOptions(
    IN PFILE_FULL_EA_INFORMATION EaBuffer,
    IN ULONG EaLength,
    IN OUT PNFS41_MOUNT_CONFIG Config);
NTSTATUS nfs41_CreateVNetRoot(
    IN OUT PMRX_CREATENETROOT_CONTEXT pCreateNetRootContext);
VOID nfs41_ExtractNetRootName(
    IN PUNICODE_STRING FilePathName,
    IN PMRX_SRV_CALL SrvCall,
    OUT PUNICODE_STRING NetRootName,
    OUT PUNICODE_STRING RestOfName OPTIONAL);
NTSTATUS nfs41_FinalizeSrvCall(
    PMRX_SRV_CALL pSrvCall,
    BOOLEAN Force);
NTSTATUS nfs41_FinalizeSrvCall(
    PMRX_SRV_CALL pSrvCall,
    BOOLEAN Force);
NTSTATUS nfs41_FinalizeNetRoot(
    IN OUT PMRX_NET_ROOT pNetRoot,
    IN PBOOLEAN ForceDisconnect);
NTSTATUS nfs41_FinalizeVNetRoot(
    IN OUT PMRX_V_NET_ROOT pVNetRoot,
    IN PBOOLEAN ForceDisconnect);
NTSTATUS GetConnectionHandle(
    IN PUNICODE_STRING ConnectionName,
    IN PVOID EaBuffer,
    IN ULONG EaLength,
    OUT PHANDLE Handle);
NTSTATUS nfs41_CreateConnection(
    IN PRX_CONTEXT RxContext,
    OUT PBOOLEAN PostToFsp);
NTSTATUS nfs41_DeleteConnection(
    IN PRX_CONTEXT RxContext,
    OUT PBOOLEAN PostToFsp);

/* nfs41sys_openclose.c */
NTSTATUS marshal_nfs41_open(
    nfs41_updowncall_entry *entry,
    unsigned char *buf,
    ULONG buf_len,
    ULONG *len);
NTSTATUS marshal_nfs41_collapse_open(
    nfs41_updowncall_entry *entry,
    unsigned char *buf,
    ULONG buf_len,
    ULONG *len);
NTSTATUS marshal_nfs41_cleanup_fobx(
    nfs41_updowncall_entry *entry,
    unsigned char *buf,
    ULONG buf_len,
    ULONG *len);
NTSTATUS marshal_nfs41_close(
    nfs41_updowncall_entry *entry,
    unsigned char *buf,
    ULONG buf_len,
    ULONG *len);
NTSTATUS unmarshal_nfs41_open(
    nfs41_updowncall_entry *cur,
    const unsigned char *restrict *restrict buf);
NTSTATUS nfs41_AreFilesAliased(
    PFCB a,
    PFCB b);
NTSTATUS nfs41_DeallocateForFobx(
    IN OUT PMRX_FOBX pFobx);
NTSTATUS
nfs41_CleanupFobx(
    IN PRX_CONTEXT RxContext);
NTSTATUS nfs41_Create(
    IN OUT PRX_CONTEXT RxContext);
NTSTATUS nfs41_CollapseOpen(
    IN OUT PRX_CONTEXT RxContext);
NTSTATUS nfs41_ShouldTryToCollapseThisOpen(
    IN OUT PRX_CONTEXT RxContext);
NTSTATUS nfs41_CloseSrvOpen(
    IN OUT PRX_CONTEXT RxContext);
NTSTATUS nfs41_invalidate_cache(
    IN PRX_CONTEXT RxContext);
ULONG nfs41_compute_deleg_buffering_state(
    IN PMRX_SRV_OPEN SrvOpen,
    IN nfs41_open_delegation_type deleg_type);
NTSTATUS nfs41_ComputeNewBufferingState(
    IN OUT PMRX_SRV_OPEN pSrvOpen,
    IN PVOID pMRxContext,
    OUT ULONG *pNewBufferingState);

/* nfs41sys_readwrite.c */
NTSTATUS marshal_nfs41_rw(
    nfs41_updowncall_entry *entry,
    unsigned char *buf,
    ULONG buf_len,
    ULONG *len);
NTSTATUS unmarshal_nfs41_rw(
    nfs41_updowncall_entry *cur,
    const unsigned char *restrict *restrict buf);
NTSTATUS nfs41_Read(
    IN OUT PRX_CONTEXT RxContext);
NTSTATUS nfs41_Write(
    IN OUT PRX_CONTEXT RxContext);
ULONG nfs41_ExtendForCache(
    IN OUT PRX_CONTEXT RxContext,
    IN PLARGE_INTEGER pNewFileSize,
    OUT PLARGE_INTEGER pNewAllocationSize);

/* nfs41sys_reparse.c */
NTSTATUS marshal_nfs41_reparse_get(
    nfs41_updowncall_entry *entry,
    unsigned char *buf,
    ULONG buf_len,
    ULONG *len);
void unmarshal_nfs41_get_reparse(
    nfs41_updowncall_entry *cur,
    const unsigned char *restrict *restrict buf);
NTSTATUS marshal_nfs41_reparse_set(
    nfs41_updowncall_entry *entry,
    unsigned char *buf,
    ULONG buf_len,
    ULONG *len);
void unmarshal_nfs41_set_reparse(
    nfs41_updowncall_entry *cur,
    const unsigned char *restrict *restrict buf);
NTSTATUS nfs41_SetReparsePoint(
    IN OUT PRX_CONTEXT RxContext);
NTSTATUS nfs41_GetReparsePoint(
    IN OUT PRX_CONTEXT RxContext);
void print_reparse_buffer(
    PREPARSE_DATA_BUFFER r);

/* nfs41_updowncall.c */
NTSTATUS marshall_unicode_string_as_utf8(
    IN OUT unsigned char **pos,
    IN PCUNICODE_STRING str);
NTSTATUS marshall_unicode_filename_as_utf8(
    IN OUT unsigned char **pos,
    IN PCUNICODE_STRING str);
NTSTATUS marshal_nfs41_header(
    nfs41_updowncall_entry *entry,
    unsigned char *buf,
    ULONG buf_len,
    ULONG *len);
void unmarshal_nfs41_attrget(
    nfs41_updowncall_entry *cur,
    PVOID attr_value,
    ULONG *attr_len,
    const unsigned char *restrict *restrict buf,
    BOOL copy_partial);
void unmarshal_nfs41_getchangeattr(
    nfs41_updowncall_entry *cur,
    PULONGLONG dest_buf,
    const unsigned char *restrict *restrict buf);
NTSTATUS nfs41_UpcallCreate(
    IN PNFS41_DEVICE_EXTENSION restrict DevExt,
    IN nfs41_opcodes opcode,
    IN PSECURITY_CLIENT_CONTEXT clnt_sec_ctx,
    IN HANDLE session,
    IN HANDLE open_state,
    IN DWORD version,
    IN PUNICODE_STRING filename,
    OUT nfs41_updowncall_entry **entry_out);
void nfs41_UpcallDestroy(nfs41_updowncall_entry *entry);
NTSTATUS nfs41_UpcallWaitForReply(
    IN PNFS41_DEVICE_EXTENSION restrict DevExt,
    IN nfs41_updowncall_entry *entry,
    IN LONGLONG secs);
NTSTATUS nfs41_upcall(
    IN PNFS41_DEVICE_EXTENSION restrict DevExt,
    OUT unsigned char *restrict outbuf,
    IN ULONG outbuf_len,
    OUT ULONG_PTR *restrict informationtoreturn);
NTSTATUS nfs41_downcall(
    IN PNFS41_DEVICE_EXTENSION restrict DevExt,
    IN const unsigned char *restrict inbuf,
    IN ULONG inbuf_len);
NTSTATUS nfs41_delaykxid(
    IN PRX_CONTEXT RxContext);

/* nfs41sys_getfileinfo.c */
NTSTATUS marshal_nfs41_filequery(
    nfs41_updowncall_entry *entry,
    unsigned char *buf,
    ULONG buf_len,
    ULONG *len);
void unmarshal_nfs41_getattr(
    nfs41_updowncall_entry *cur,
    const unsigned char *restrict *restrict buf);
NTSTATUS nfs41_QueryFileInformation(
    IN OUT PRX_CONTEXT RxContext);

/* nfs41sys_setfileinfo.c */
NTSTATUS marshal_nfs41_fileset(
    nfs41_updowncall_entry *entry,
    unsigned char *buf,
    ULONG buf_len,
    ULONG *len);
NTSTATUS unmarshal_nfs41_setattr(
    nfs41_updowncall_entry *cur,
    const unsigned char *restrict *restrict buf);
NTSTATUS nfs41_SetFileInformation(
    IN OUT PRX_CONTEXT RxContext);
NTSTATUS nfs41_SetFileInformationAtCleanup(
      IN OUT PRX_CONTEXT RxContext);

/* nfs41sys_volinfo.c */
NTSTATUS marshal_nfs41_volume(
    nfs41_updowncall_entry *entry,
    unsigned char *buf,
    ULONG buf_len,
    ULONG *len);
void unmarshal_nfs41_volume(
    nfs41_updowncall_entry *cur,
    const unsigned char *restrict *restrict buf);
void nfs41_volume_query_cache_init(
    PNFS41_V_NET_ROOT_EXTENSION vnetroot);
void nfs41_volume_query_cache_destroy(
    PNFS41_V_NET_ROOT_EXTENSION vnetroot);
NTSTATUS nfs41_QueryVolumeInformation(
    IN OUT PRX_CONTEXT RxContext);

#endif /* !_NFS41SYS_DRIVER_H_ */
