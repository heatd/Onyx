/*
 * Copyright (c) 2026 Pedro Falcato
 * This file is part of Onyx, and is released under the terms of the GPLv2 License
 * check LICENSE at the root directory for more information
 *
 * SPDX-License-Identifier: GPL-2.0-only
 */
#ifndef _ONYX_ARM64_PLATFORM_THREAD_H
#define _ONYX_ARM64_PLATFORM_THREAD_H

#include <onyx/arm64/intrinsics.h>

struct thread;

#define arch_set_current_thread(thread) msr("sp_el0", thread)

static inline void exit_arch(void)
{
}

__attribute__((pure)) static inline struct thread *get_current_thread(void)
{
    return (struct thread *) mrs_stable("sp_el0");
}
#define get_current_thread get_current_thread

#endif
