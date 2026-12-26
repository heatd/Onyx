/*
 * Copyright (c) 2026 Pedro Falcato
 * This file is part of Onyx, and is released under the terms of the GPLv2 License
 * check LICENSE at the root directory for more information
 *
 * SPDX-License-Identifier: GPL-2.0-only
 */
#ifndef _HOST_PLATFORM_H
#define _HOST_PLATFORM_H

/* Stubbed... */

constexpr bool platform_has_msi(void)
{
    return false;
}

static inline int platform_allocate_msi_interrupts(unsigned int num_vectors, bool addr64,
                                                   struct pci_msi_data *data, unsigned int flags,
                                                   unsigned int target_cpu)
{
    return -1;
}

#endif
