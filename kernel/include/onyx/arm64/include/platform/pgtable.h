/*
 * Copyright (c) 2025 - 2026 Pedro Falcato
 * This file is part of Onyx, and is released under the terms of the GPLv2 License
 * check LICENSE at the root directory for more information
 *
 * SPDX-License-Identifier: GPL-2.0-only
 */
#ifndef _ONYX_PGTABLE_ARCH_H
#define _ONYX_PGTABLE_ARCH_H

#include <stdbool.h>

#include <onyx/atomic.h>
#include <onyx/mm_address_space.h>
#include <onyx/types.h>
#include <onyx/vm.h>

__BEGIN_CDECLS

typedef u64 pgdval_t;
typedef u64 p4dval_t;
typedef u64 pudval_t;
typedef u64 pmdval_t;
typedef u64 pteval_t;
typedef u64 pgprotval_t;

extern unsigned int arm64_paging_levels;

#define ARM64_MMU_VALID           (1UL << 0)
#define ARM64_MMU_TABLE           (1UL << 1)
#define ARM64_MMU_PAGE            (1UL << 1)
#define ARM64_MMU_BLOCK           (0 << 1)
#define ARM64_MMU_XN              (1UL << 54)
#define ARM64_MMU_PXN             (1UL << 53)
#define ARM64_MMU_CONTIGUOUS      (1UL << 52)
#define ARM64_MMU_DBM             (1UL << 51)
#define ARM64_MMU_nG              (1UL << 11)
#define ARM64_MMU_AF              (1UL << 10)
#define ARM64_MMU_NON_SHAREABLE   (0 << 8)
#define ARM64_MMU_OUTER_SHAREABLE (1 << 9)
#define ARM64_MMU_INNER_SHAREABLE (3 << 8)
#define _PAGE_READONLY            (1 << 7)
#define ARM64_MMU_EL0             (1 << 6)

#define ARM64_PTE_ADDR_MASK 0x0007fffffffff000
#define _PAGE_TABLE         ARM64_MMU_TABLE
#define _PAGE_PRESENT       ARM64_MMU_VALID
#define _PAGE_USER          ARM64_MMU_EL0
#define _PAGE_ACCESSED      ARM64_MMU_AF
/* bits [58:55] are ignored for software use */
#define _PAGE_DIRTY         ARM64_MMU_DBM
#define _PAGE_GLOBAL        (1 << 8)
/* Use one of the ignored bits as SPECIAL. This will annotate zero page mappings (so we don't
 * increment mapcount on zero_page and thus blow it up). add_mapcount and sub_mapcount will not be
 * called on these struct pages. */
#define _PAGE_SPECIAL       (1UL << 55)
#define _PAGE_NX            (ARM64_MMU_XN | ARM64_MMU_PXN)

#define _PAGE_PROTNONE ARM64_MMU_nG

typedef struct pgd
{
    pgdval_t pgd;
} pgd_t;

typedef struct p4d
{
    p4dval_t p4d;
} p4d_t;

typedef struct pud
{
    pudval_t pud;
} pud_t;

typedef struct pmd
{
    pmdval_t pmd;
} pmd_t;

typedef struct pte
{
    pteval_t pte;
} pte_t;

typedef struct pgprot
{
    pgprotval_t pgprot;
} pgprot_t;

extern int pgd_shift, p4d_ptrs;

#define PTRS_PER_PGD 512
#define PGD_SHIFT    pgd_shift

#define PTRS_PER_P4D p4d_ptrs
#define P4D_SHIFT    39

#define PTRS_PER_PUD 512
#define PUD_SHIFT    30

#define PTRS_PER_PMD 512
#define PMD_SHIFT    21

#define PTRS_PER_PTE 512
#define PTE_SHIFT    12

#define __tovirt(x) (void *) (((uintptr_t) (x)) + PHYS_BASE)

static inline bool pml5_present(void)
{
    return arm64_paging_levels == 5;
}

static inline unsigned long pgd_index(unsigned long addr)
{
    return (addr >> PGD_SHIFT) & (PTRS_PER_PGD - 1);
}

static inline pgd_t *pgd_offset(struct mm_address_space *mm, unsigned long addr)
{
    return (pgd_t *) __tovirt(mm->arch_mmu.top_pt) + pgd_index(addr);
}

#define pgd_val(x)    ((x).pgd)
#define p4d_val(x)    ((x).p4d)
#define pud_val(x)    ((x).pud)
#define pmd_val(x)    ((x).pmd)
#define pte_val(x)    ((x).pte)
#define pgprot_val(x) ((x).pgprot)

#define __pgd(x)    ((pgd_t) {(x)})
#define __p4d(x)    ((p4d_t) {(x)})
#define __pud(x)    ((pud_t) {(x)})
#define __pmd(x)    ((pmd_t) {(x)})
#define __pte(x)    ((pte_t) {(x)})
#define __pgprot(x) ((pgprot_t) {(x)})

static inline unsigned long p4d_index(unsigned long addr)
{
    return (addr >> P4D_SHIFT) & (PTRS_PER_P4D - 1);
}

static inline unsigned long pgd_addr(pgd_t pgd)
{
    return pgd_val(pgd) & ARM64_PTE_ADDR_MASK;
}

static inline p4d_t *p4d_offset(pgd_t *pgd, unsigned long addr)
{
    if (!pml5_present())
        return (p4d_t *) pgd;
    return (p4d_t *) __tovirt(pgd_addr(*pgd)) + p4d_index(addr);
}

static inline unsigned long pud_index(unsigned long addr)
{
    return (addr >> PUD_SHIFT) & (PTRS_PER_PUD - 1);
}

static inline unsigned long p4d_addr(p4d_t pgd)
{
    return p4d_val(pgd) & ARM64_PTE_ADDR_MASK;
}

static inline pud_t *pud_offset(p4d_t *p4d, unsigned long addr)
{
    return (pud_t *) __tovirt(p4d_addr(*p4d)) + pud_index(addr);
}

static inline unsigned long pmd_index(unsigned long addr)
{
    return (addr >> PMD_SHIFT) & (PTRS_PER_PMD - 1);
}

static inline unsigned long pud_addr(pud_t pgd)
{
    return pud_val(pgd) & ARM64_PTE_ADDR_MASK;
}

static inline pmd_t *pmd_offset(pud_t *pud, unsigned long addr)
{
    return (pmd_t *) __tovirt(pud_addr(*pud)) + pmd_index(addr);
}

static inline unsigned long pte_index(unsigned long addr)
{
    return (addr >> PTE_SHIFT) & (PTRS_PER_PTE - 1);
}

static inline unsigned long pmd_addr(pmd_t pgd)
{
    return pmd_val(pgd) & ARM64_PTE_ADDR_MASK;
}

static inline pte_t *pte_offset(pmd_t *pmd, unsigned long addr)
{
    return (pte_t *) __tovirt(pmd_addr(*pmd)) + pte_index(addr);
}

static inline unsigned long pte_addr(pte_t pgd)
{
    return pte_val(pgd) & ARM64_PTE_ADDR_MASK;
}

static inline bool pgd_none(pgd_t pgd)
{
    if (!pml5_present())
        return false;
    return pgd_val(pgd) == 0;
}

static inline bool p4d_none(p4d_t p4d)
{
    return p4d_val(p4d) == 0;
}

static inline bool pud_none(pud_t pud)
{
    return pud_val(pud) == 0;
}

static inline bool pmd_none(pmd_t pmd)
{
    return pmd_val(pmd) == 0;
}

static inline bool pte_none(pte_t pte)
{
    return pte_val(pte) == 0;
}

static inline bool pgd_present(pgd_t pgd)
{
    if (!pml5_present())
        return true;
    return pgd_val(pgd) & _PAGE_PRESENT;
}

static inline bool p4d_present(p4d_t p4d)
{
    return p4d_val(p4d) & _PAGE_PRESENT;
}

static inline bool pud_present(pud_t pud)
{
    return pud_val(pud) & _PAGE_PRESENT;
}

static inline bool pmd_present(pmd_t pmd)
{
    return pmd_val(pmd) & (_PAGE_PRESENT | _PAGE_PROTNONE);
}

static inline bool pte_present(pte_t pte)
{
    return pte_val(pte) & (_PAGE_PRESENT | _PAGE_PROTNONE);
}

#define KERNEL_PGTBL (_PAGE_PRESENT | _PAGE_TABLE)
#define USER_PGTBL   (KERNEL_PGTBL | _PAGE_USER)

static inline pte_t pte_mkpte(u64 phys, pgprot_t prot)
{
    return __pte(phys | pgprot_val(prot));
}

static inline pmd_t pmd_mkpmd(u64 phys, pgprot_t prot)
{
    return __pmd(phys | pgprot_val(prot));
}

static inline pud_t pud_mkpud(u64 phys, pgprot_t prot)
{
    return __pud(phys | pgprot_val(prot));
}

static inline p4d_t p4d_mkp4d(u64 phys, pgprot_t prot)
{
    return __p4d(phys | pgprot_val(prot));
}

static inline pgd_t pgd_mkpgd(u64 phys, pgprot_t prot)
{
    return __pgd(phys | pgprot_val(prot));
}

static inline bool pte_special(pte_t pte)
{
    return pte_val(pte) & _PAGE_SPECIAL;
}

static inline bool pmd_special(pmd_t pmd)
{
    return pmd_val(pmd) & _PAGE_SPECIAL;
}

static inline bool pte_accessed(pte_t pte)
{
    return pte_val(pte) & _PAGE_ACCESSED;
}

static inline bool pte_user(pte_t pte)
{
    return pte_val(pte) & _PAGE_USER;
}

static inline bool pte_write(pte_t pte)
{
    return !(pte_val(pte) & _PAGE_READONLY);
}

static inline bool pte_user_exec(pte_t pte)
{
    return (pte_val(pte) & (_PAGE_USER | ARM64_MMU_XN)) == _PAGE_USER;
}

static inline bool pte_kernel_exec(pte_t pte)
{
    return (pte_val(pte) & (_PAGE_USER | ARM64_MMU_PXN)) == 0;
}

static inline bool pte_exec(pte_t pte)
{
    return pte_user_exec(pte) || pte_kernel_exec(pte);
}

static inline bool pte_dirty(pte_t pte)
{
    return pte_val(pte) & _PAGE_DIRTY;
}

static inline bool pte_global(pte_t pte)
{
    return pte_val(pte) & _PAGE_GLOBAL;
}

static void set_pgd(pgd_t *pgd, pgd_t val)
{
    WRITE_ONCE(pgd_val(*pgd), pgd_val(val));
}
#define set_pgd set_pgd

static inline pte_t pte_clear_young(pte_t pte)
{
    return __pte(pte_val(pte) & ~_PAGE_ACCESSED);
}

static inline pte_t pte_mkyoung(pte_t pte)
{
    return __pte(pte_val(pte) | _PAGE_ACCESSED);
}

static inline bool pte_young(pte_t pte)
{
    return pte_val(pte) & _PAGE_ACCESSED;
}

static inline pte_t pte_mkwrite(pte_t pte, struct vm_area_struct *vma)
{
    return __pte((pte_val(pte) | _PAGE_DIRTY) & ~_PAGE_READONLY);
}

static inline pte_t pte_mkpte_from_huge(pmd_t pmd)
{
    return __pte(pmd_val(pmd) | ARM64_MMU_PAGE);
}

static inline pte_t pte_advance_addr(pte_t pte)
{
    return __pte(pte_val(pte) + PAGE_SIZE);
}

/* PML4-level hugepages not supported on x86, for now... */
#define ARCH_HUGE_PUD_SUPPORT 1
#define ARCH_HUGE_PMD_SUPPORT 1

static inline bool pud_huge(pud_t pud)
{
    return pud_present(pud) && !(pud_val(pud) & _PAGE_TABLE);
}

static inline bool pmd_huge(pmd_t pmd)
{
    return pmd_present(pmd) && !(pmd_val(pmd) & _PAGE_TABLE);
}

static inline pmd_t pmd_mkpmd_huge(u64 phys, pgprot_t prot)
{
    return __pmd(phys | (pgprot_val(prot) & ~_PAGE_TABLE));
}

static inline bool pud_user(pud_t pud)
{
    return pud_val(pud) & _PAGE_USER;
}

static inline bool pud_write(pud_t pud)
{
    return !(pud_val(pud) & _PAGE_READONLY);
}

static inline bool pud_user_exec(pud_t pud)
{
    return (pud_val(pud) & (_PAGE_USER | ARM64_MMU_XN)) == _PAGE_USER;
}

static inline bool pud_kernel_exec(pud_t pud)
{
    return (pud_val(pud) & (_PAGE_USER | ARM64_MMU_PXN)) == 0;
}

static inline bool pud_exec(pud_t pud)
{
    return pud_user_exec(pud) || pud_kernel_exec(pud);
}

static inline bool pud_dirty(pud_t pud)
{
    return pud_val(pud) & _PAGE_DIRTY;
}

static inline bool pud_accessed(pud_t pud)
{
    return pud_val(pud) & _PAGE_ACCESSED;
}

static inline bool pud_global(pud_t pud)
{
    return pud_val(pud) & _PAGE_GLOBAL;
}

static inline bool pmd_user(pmd_t pmd)
{
    return pmd_val(pmd) & _PAGE_USER;
}

static inline bool pmd_write(pmd_t pmd)
{
    return !(pmd_val(pmd) & _PAGE_READONLY);
}

static inline bool pmd_user_exec(pmd_t pmd)
{
    return (pmd_val(pmd) & (_PAGE_USER | ARM64_MMU_XN)) == _PAGE_USER;
}

static inline bool pmd_kernel_exec(pmd_t pmd)
{
    return (pmd_val(pmd) & (_PAGE_USER | ARM64_MMU_PXN)) == 0;
}

static inline bool pmd_exec(pmd_t pmd)
{
    return pmd_user_exec(pmd) || pmd_kernel_exec(pmd);
}

static inline bool pmd_dirty(pmd_t pmd)
{
    return pmd_val(pmd) & _PAGE_DIRTY;
}

static inline bool pmd_accessed(pmd_t pmd)
{
    return pmd_val(pmd) & _PAGE_ACCESSED;
}

static inline bool pmd_global(pmd_t pmd)
{
    return pmd_val(pmd) & _PAGE_GLOBAL;
}

static inline bool p4d_folded(void)
{
    return !pml5_present();
}

#define pud_folded() (0)
#define pmd_folded() (0)

static inline pte_t pte_wrprotect(pte_t pte)
{
    return __pte((pte_val(pte) & ~_PAGE_DIRTY) | _PAGE_READONLY);
}

static inline pmd_t pmd_wrprotect(pmd_t pmd)
{
    return __pmd((pmd_val(pmd) & ~_PAGE_DIRTY) | _PAGE_READONLY);
}

#define PGPROT_VM_MASK      (VM_READ | VM_WRITE | VM_EXEC | VM_USER)
#define ARM64_MAX_NR_PGPROT (PGPROT_VM_MASK + 1)
extern const pgprotval_t arm64_pgprot[ARM64_MAX_NR_PGPROT];

static inline pgprot_t calc_pgprot(u64 phys, u64 prot)
{
    bool special = phys == (u64) page_to_phys(vm_get_zero_page()) || prot & VM_PFNMAP;
    pgprotval_t extra = (special ? _PAGE_SPECIAL : 0);

    return __pgprot(arm64_pgprot[prot & PGPROT_VM_MASK] | extra);
}

static inline bool pte_protnone(pte_t pte)
{
    return (pte_val(pte) & (_PAGE_PRESENT | _PAGE_PROTNONE)) == _PAGE_PROTNONE;
}

static inline bool pmd_protnone(pmd_t pmd)
{
    return (pmd_val(pmd) & (_PAGE_PRESENT | _PAGE_PROTNONE)) == _PAGE_PROTNONE;
}

#define ARCH_SWAP_NR_TYPES  16
#define ARCH_SWP_TYPE_SHIFT 60
#define ARCH_SWP_OFF_SHIFT  11
#define ARCH_SWP_OFF_MASK   ((1UL << ARCH_SWP_TYPE_SHIFT) - 1)

/* Swap entry format:  64 | type (4 bits) 60 | offset (in hw pages) | PROT_NONE (aliases with nG,
 * bit 11) |
 * ... | 0 (PRESENT). PROT_NONE must not conflict with any important permission or A/D (because
 * we'll use it after faulting it back). */
#define SWP_TYPE(entry)   ((entry).swp >> ARCH_SWP_TYPE_SHIFT)
#define SWP_OFFSET(entry) (((entry).swp & ARCH_SWP_OFF_MASK) >> ARCH_SWP_OFF_SHIFT)
#define SWP_ENTRY(type, offset) \
    ((swp_entry_t) {.swp = (type) << ARCH_SWP_TYPE_SHIFT | (offset) << ARCH_SWP_OFF_SHIFT})

#define pte_to_swp_entry(pte) ((swp_entry_t) {.swp = pte_val(pte)})

/**
 * @brief Invalidate the TLB after upgrading PTE protection
 * Invalidates the TLB when upgrading PTE permissions. It isn't required to sync this invalidation
 * with other cores.
 * @param mm Address space
 * @param virt Virtual address to invalidate
 */
void tlbi_upgrade_pte_prots(struct mm_address_space *mm, unsigned long virt);

/**
 * @brief Handle a seemingly spurious fault locally
 * Make sure we sync the TLB when we find a spurious fault.
 * @param mm Address space
 * @param virt Virtual address to invalidate
 */
void tlbi_handle_spurious_fault_pte(struct mm_address_space *mm, unsigned long virt);

void set_pte_sync_caches(pte_t val);
void set_pmd_sync_caches(pmd_t val);

static inline void set_pte(pte_t *pte, pte_t val)
{
    bool present_accessible = pte_present(val) && !pte_protnone(val);

    if (unlikely(present_accessible && pte_exec(val) && !pte_special(val)))
        set_pte_sync_caches(val);

    WRITE_ONCE(pte_val(*pte), pte_val(val));
    if (unlikely(present_accessible && !pte_user(val)))
    {
        /* Kernel PTE stores need to be fully serialized in order for the page table walker to sync
         * up with us. Thus issue a dsb sy + isb.
         * Note that this is not an issue for user PTEs because those are either harmless (we get a
         * spurious fault), or we'll flush the TLB (and do this anyway).
         */
        dsb(sy);
        isb();
    }
}
#define set_pte set_pte

static inline void set_pmd(pmd_t *pmd, pmd_t val)
{
    bool present_accessible = pmd_present(val) && !pmd_protnone(val) && pmd_huge(val);

    if (unlikely(present_accessible && pmd_exec(val) && !pmd_special(val)))
        set_pmd_sync_caches(val);

    WRITE_ONCE(pmd_val(*pmd), pmd_val(val));
    if (unlikely(pmd_present(val) && !pmd_protnone(val) && !pmd_user(val)))
    {
        /* Kernel PTE stores need to be fully serialized in order for the page table walker to sync
         * up with us. Thus issue a dsb sy + isb.
         * Note that this is not an issue for user PTEs because those are either harmless (we get a
         * spurious fault), or we'll flush the TLB (and do this anyway).
         */
        dsb(sy);
        isb();
    }
}
#define set_pmd set_pmd

void flush_tlb_page(struct vm_area_struct *vma, unsigned long addr);
void flush_tlb_asid(u16 asid);

static inline void set_pte_over(struct vm_area_struct *vma, unsigned long addr, pte_t *pte,
                                pte_t val)
{
    /* We need a BBM sequence when mapping over the pte, changing
     * the OA */
    set_pte(pte, __pte(0));
    flush_tlb_page(vma, addr);
    set_pte(pte, val);
}
#define set_pte_over set_pte_over

static inline void set_pmd_over(struct vm_area_struct *vma, unsigned long addr, pmd_t *pmd,
                                pmd_t val)
{
    /* We need a BBM sequence when mapping over the pte, changing
     * the OA */
    set_pmd(pmd, __pmd(0));
    flush_tlb_page(vma, addr);
    set_pmd(pmd, val);
}
#define set_pmd_over set_pmd_over

__END_CDECLS

#endif
