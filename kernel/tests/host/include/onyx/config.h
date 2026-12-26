/*
 * Copyright (c) 2026 Pedro Falcato
 * This file is part of Onyx, and is released under the terms of the GPLv2 License
 * check LICENSE at the root directory for more information
 *
 * SPDX-License-Identifier: GPL-2.0-only
 */

/* Host (userspace) test build config. Replaces the generated kernel/include/onyx/config.h. */
#define CONFIG_X86          y
#define CONFIG_NET          y
#define CONFIG_KUNIT        y
#define CONFIG_SMP_NR_CPUS  1
