/*
 * Copyright (c) 2022 - 2023 Pedro Falcato
 * This file is part of Onyx, and is released under the terms of the GPLv2 License
 * check LICENSE at the root directory for more information
 *
 * SPDX-License-Identifier: GPL-2.0-only
 */

#ifndef _ONYX_TYPES_H
#define _ONYX_TYPES_H

#ifndef __is_onyx_kernel
#include <uapi/types.h>
#else
#include <stddef.h>
#include <stdint.h>

#ifndef __ASSEMBLY__

// Traditional sN and uN typedefs

typedef int8_t __s8;
typedef int16_t __s16;
typedef int32_t __s32;
typedef int64_t __s64;

typedef uint8_t __u8;
typedef uint16_t __u16;
typedef uint32_t __u32;
typedef uint64_t __u64;

typedef uintptr_t __uptr;
typedef size_t __usize;

#ifdef __is_onyx_kernel

typedef __s8 s8;
typedef __s16 s16;
typedef __s32 s32;
typedef __s64 s64;
typedef __u8 u8;
typedef __u16 u16;
typedef __u32 u32;
typedef __u64 u64;

#ifdef __CHECKER__
#define __bitwise __attribute__((bitwise))
#else
#define __bitwise
#endif

typedef __bitwise __u8 __le8;
typedef __bitwise __u16 __le16;
typedef __bitwise __u16 __le16;
typedef __bitwise __u32 __le32;
typedef __bitwise __u64 __le64;

typedef __bitwise __u8 __be8;
typedef __bitwise __u16 __be16;
typedef __bitwise __u16 __be16;
typedef __bitwise __u32 __be32;
typedef __bitwise __u64 __be64;

#endif

#endif

#include <uapi/posix-types.h>

#endif

#endif
