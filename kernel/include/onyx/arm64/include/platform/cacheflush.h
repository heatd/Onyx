/*
 * Copyright (c) 2026 Pedro Falcato
 * This file is part of Onyx, and is released under the terms of the GPLv2 License
 * check LICENSE at the root directory for more information
 *
 * SPDX-License-Identifier: GPL-2.0-only
 */
#ifndef _ONYX_ARM64_CACHEFLUSH_H
#define _ONYX_ARM64_CACHEFLUSH_H

#include <onyx/page.h>

static inline void flush_dcache_folio(struct folio *folio)
{
    folio_clear_dcache_clean(folio);
}
#define flush_dcache_folio flush_dcache_folio

#endif
