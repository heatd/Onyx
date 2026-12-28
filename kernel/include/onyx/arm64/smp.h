/*
 * Copyright (c) 2026 Pedro Falcato
 * This file is part of Onyx, and is released under the terms of the GPLv2 License
 * check LICENSE at the root directory for more information
 *
 * SPDX-License-Identifier: GPL-2.0-only
 */
#ifndef _ONYX_ARM64_SMP_H
#define _ONYX_ARM64_SMP_H

#include <onyx/compiler.h>

struct arm64_smp_ops
{
    const char *name;
    int (*boot_cpu)(unsigned long mpidr, unsigned long entry, unsigned long context_id);
};

__BEGIN_CDECLS

void arm64_set_smp_ops(const struct arm64_smp_ops *ops);

__END_CDECLS

#endif
