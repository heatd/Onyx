/*
 * Copyright (c) 2026 Pedro Falcato
 * This file is part of Onyx, and is released under the terms of the GPLv2 License
 * check LICENSE at the root directory for more information
 *
 * SPDX-License-Identifier: GPL-2.0-only
 */
#define pr_fmt(fmt) "arm64/cache: " fmt
#include <stdio.h>

#include <onyx/arm64/intrinsics.h>
#include <onyx/page.h>
#include <onyx/pgtable.h>
#include <onyx/vm.h>

#define CTR_IDC (1U << 28)
#define CTR_DIC (1U << 29)

static unsigned long dcache_stride;
static unsigned long icache_stride;
static bool needs_dcache_clean;
static bool needs_icache_invalidate;

static inline void __sync_dcache_icache_range(unsigned long start, unsigned long end)
{
    unsigned long p;

    start &= -dcache_stride;

    /* No cache setup yet? Hmm. Just bail. */
    if (unlikely(!dcache_stride || !icache_stride))
        return;

    /* First, we clear the dcache down to PoU (Point of Unification). This is usually something
     * like L2. */
    if (needs_dcache_clean)
    {
        for (p = start; p < end; p += dcache_stride)
            __asm__ __volatile__("dc cvau, %0" ::"r"(p) : "memory");
    }
    /* This barrier both serves as a way to quiesce dc invalidates, and as a way to wait for any
     * possible reordered writes here. */
    dsb(ish);

    /* Now we invalidate the icache down to PoU as well, reaching coherence. */
    if (needs_icache_invalidate)
    {
        for (p = start; p < end; p += icache_stride)
            __asm__ __volatile__("ic ivau, %0" ::"r"(p) : "memory");
        dsb(ish);
    }
    isb();
}

static inline void __sync_dcache_icache_folio(struct folio *folio)
{
    unsigned long start = (unsigned long) FOLIO_TO_VIRT(folio);

    /* We haven't cleaned this folio since (at least) the last write. Clean it. */
    if (!folio_test_dcache_clean(folio))
    {
        __sync_dcache_icache_range(start, start + folio_size(folio));
        folio_set_dcache_clean(folio);
    }
}

void set_pte_sync_caches(pte_t val)
{
    struct folio *folio = page_folio(phys_to_page(pte_addr(val)));
    __sync_dcache_icache_folio(folio);
}

void set_pmd_sync_caches(pmd_t val)
{
    struct folio *folio = page_folio(phys_to_page(pmd_addr(val)));
    __sync_dcache_icache_folio(folio);
}

void arm64_init_caches(void)
{
    unsigned long ctr = mrs("ctr_el0");
    icache_stride = 4 << (ctr & 0xf);
    dcache_stride = 4 << ((ctr >> 16) & 0xf);

    needs_dcache_clean = !(ctr & CTR_IDC);
    needs_icache_invalidate = !(ctr & CTR_DIC);
    pr_info("icache stride = %lu bytes, dcache stride = %lu bytes\n", icache_stride, dcache_stride);
    pr_info("needs dcache to PoU = %s, needs icache to PoU = %s\n",
            needs_dcache_clean ? "yes" : "no", needs_icache_invalidate ? "yes" : "no");
}
