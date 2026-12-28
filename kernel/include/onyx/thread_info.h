/*
 * Copyright (c) 2026 Pedro Falcato
 * This file is part of Onyx, and is released under the terms of the GPLv2 License
 * check LICENSE at the root directory for more information
 *
 * SPDX-License-Identifier: GPL-2.0-only
 */
#ifndef _ONYX_THREAD_INFO_H
#define _ONYX_THREAD_INFO_H

#ifdef CONFIG_PREEMPT_COUNT_IN_THREAD
struct thread_info
{
    unsigned int preempt_count;
};
#endif
#endif
