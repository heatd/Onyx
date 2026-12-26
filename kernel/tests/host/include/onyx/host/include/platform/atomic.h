/*
 * Copyright (c) 2026 Pedro Falcato
 * This file is part of Onyx, and is released under the terms of the GPLv2 License
 * check LICENSE at the root directory for more information
 *
 * SPDX-License-Identifier: GPL-2.0-only
 */

/* No support for multithreading for now. At some point, C11 atomic fences are basically drop-in. */

#define smp_rmb()
#define smp_wmb()
#define smp_mb()
