/* NFSv4.1 client for Windows
 * Copyright (C) 2023-2026 Roland Mainz <roland.mainz@nrubsig.org>
 *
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

#ifndef _NFS41SYS_BUILDCONFIG_H_
#define _NFS41SYS_BUILDCONFIG_H_ 1

#include "nfs41_build_features.h"

/* Driver build config */

/*
 * |NFS41_DRIVER_UPDOWNCALL_FASTPATH| - Bypass the RDBSS dispatch path for
 * the daemon up/downcall IOCTLs
 *
 * FIXME: Maybe this should be replaced with a separate device
 * to handle all priviledged daemon operations (but NOT
 * |IOCTL_NFS41_ADDCONN|+|IOCTL_NFS41_DELCONN|, because they need to
 * run from the user's LogOn), with a device ACL to allow only
 * access for groups "SYSTEM" and "Adminstrator".
 */
#define NFS41_DRIVER_UPDOWNCALL_FASTPATH 1

/*
 * |NFS41_DRIVER_INTERCEPT_SET_SPARSE| - Intercept |FSCTL_SET_SPARSE|
 * because the default RDBSS implemenation in |RxCommonFileSystemControl()|
 * disables local buffering, sets |SrvOpen->BufferingFlags = 0| and
 * disables SRV_OPEN collapsing.
 *
 * Since we treat all regular NFS files as sparse this damages performance.
 * FIXME: |RxCommonFileSystemControl()| should be fixed instead, IMO
 * each RDR should do it's own handling of |FCB_STATE_DISABLE_LOCAL_BUFFERING|
 * |SrvOpen->BufferingFlags| and |FCB_STATE_COLLAPSING_ENABLED|
 */
#define NFS41_DRIVER_INTERCEPT_SET_SPARSE 1

#define NFS41_DRIVER_VOLUME_QUERY_CACHE 1

/*
 * |FORCE_POSIX_SEMANTICS_DELETE| is for bug-by-bug compatibility with the
 * original Windows NFSv3 filesystem driver
 *
 * If we ever disable this e must make sure that this works and still returns
 * errors to the caller, e.g. rm -Rf on a readonly dir must return an
 * error.
 *
 * Example:
 * ---- snip ----
 * $ ksh93 -c 'mkdir d1 && touch d1/f1 && chmod -R a-w d1 &&
 *      if rm -Rf d1 ; then echo "# Test failed" ; else
 *      echo "# Test OK" ; fi'
 * rm: cannot remove 'd1': Permission denied
 * # Test OK
 * ---- snip ----
 */
#define FORCE_POSIX_SEMANTICS_DELETE 1

#if (NTDDI_VERSION >= NTDDI_VISTA) || defined(__REACTOS__)
#define USE_LOOKASIDELISTEX_FOR_UPDOWNCALLENTRY_MEM 1
// #define LOOKASIDELISTS_STATS 1
#else
/*
 * We keep the non-LookasideListEx codepath around for
 * leak checking  and for Windows versions < Windows Vista
 */
#endif /* (NTDDI_VERSION >= NTDDI_VISTA) || defined(__REACTOS__) */

#ifdef NFS41_DRIVER_COLLAPSEOPEN
#define WINBUG_NO_COLLAPSE_IF_PRIMARYGROUPS_DIFFER 1
#endif /* NFS41_DRIVER_COLLAPSEOPEN */

/* Build Extended Create Parameter support ? */
#if (NTDDI_VERSION >= NTDDI_VISTA)
#define NFS41_DRIVER_ECP_SUPPORT 1
#endif /* (NTDDI_VERSION >= NTDDI_VISTA) */

/* debugging printout defines */
#if defined(_DEBUG)
/* Debug build defines follow... */
#define DEBUG_MARSHAL_HEADER
#define DEBUG_MARSHAL_DETAIL
//#define DEBUG_MARSHAL_DETAIL_RW
//#define DEBUG_SECURITY_TOKEN
//#define DEBUG_FSDDISPATCH 1
#define DEBUG_WARN_POSIXUNLINKRENAME_CLASSES 1
#define DEBUG_MOUNTCONFIG
//#define DEBUG_OPEN
#define DEBUG_COLLAPSEOPEN 1
#define DEBUG_AREFILESALIASED 1
#ifdef NFS41_DRIVER_ECP_SUPPORT
#define DEBUG_EXTENDEDCREATEPARAMETERS 1
#endif /* NFS41_DRIVER_ECP_SUPPORT */
//#define DEBUG_CLOSE
//#define DEBUG_CACHE
#define DEBUG_INVALIDATE_CACHE
//#define DEBUG_READ
//#define DEBUG_WRITE
#define DEBUG_FLUSH 1
//#define DEBUG_DIR_QUERY
//#define DEBUG_FILE_QUERY
//#define DEBUG_FILE_SET
//#define DEBUG_ACL_QUERY
//#define DEBUG_ACL_SET
//#define DEBUG_EA_QUERY
//#define DEBUG_EA_SET
//#define DEBUG_LOCK
#define DEBUG_FSCTL
//#define DEBUG_FSCTL_OFFLOAD_READWRITE
#define DEBUG_IOCTL
#define DEBUG_MOUNT
#define DEBUG_REPARSE
//#define DEBUG_VOLUME_QUERY
#define DEBUG_OPENFILES

//#define ENABLE_TIMINGS
//#define ENABLE_INDV_TIMINGS
#elif defined(NDEBUG)
/* Release build defines follow... */
#define DEBUG_WARN_POSIXUNLINKRENAME_CLASSES 1
#else
#error Neither _DEBUG NOR _NDEBUG defined
#endif

#endif /* !_NFS41SYS_BUILDCONFIG_H_ */
