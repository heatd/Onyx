/*
 * Copyright (c) 2018 - 2026 Pedro Falcato
 * This file is part of Onyx, and is released under the terms of the GPLv2 License
 * check LICENSE at the root directory for more information
 *
 * SPDX-License-Identifier: GPL-2.0-only
 */
#include <assert.h>
#include <stdio.h>
#include <sys/mman.h>

#include <onyx/cacheflush.h>
#include <onyx/file.h>
#include <onyx/filemap.h>
#include <onyx/ioctx.h>
#include <onyx/mm/page_lru.h>
#include <onyx/mm/vm_object.h>
#include <onyx/page.h>
#include <onyx/panic.h>
#include <onyx/scoped_lock.h>
#include <onyx/swap.h>
#include <onyx/utils.h>
#include <onyx/vm.h>

#include <onyx/utility.hpp>

vm_object::vm_object() : size{0}, flags{0}, priv{nullptr}, ops{nullptr}, ino{nullptr}, refcount{1}
{
    interval_tree_root_init(&mappings);
    spinlock_init(&page_lock);
    spinlock_init(&mapping_lock);
    INIT_LIST_HEAD(&private_list);
    spinlock_init(&private_lock);
    rwlock_init(&truncate_lock);
}

/**
 * @brief Creates a new VMO.
 *
 * @param size The size of the VMO.
 * @param priv Pointer to private, optional.
 * @return A pointer to the new VMO, or NULL if out of memory.
 */
vm_object *vmo_create(size_t size, void *priv)
{
    vm_object *vmo = new vm_object;
    if (!vmo)
        return nullptr;

    /* Default to backed */
    vmo->size = size;
    vmo->priv = priv;

    return vmo;
}

/*
 * Commits a page for a VMO backed by physical memory
 */
vmo_status_t vmo_commit_phys_page(vm_object *vmo, size_t off, page **ppage)
{
    struct page *p = alloc_page(0);
    if (!p)
        return VMO_STATUS_OUT_OF_MEM;

    *ppage = p;
    return VMO_STATUS_OK;
}

const struct vm_object_ops vmo_phys_ops = {};

/**
 * @brief Creates a new anonymously backed VMO.
 *
 * @param size The size of the VMO.
 *
 * @return A pointer to the new VMO, or NULL if out of memory.
 */
vm_object *vmo_create_phys(size_t size)
{
    vm_object *vmo = vmo_create(size, nullptr);
    if (!vmo)
        return nullptr;

    vmo->ops = &vmo_phys_ops;
    return vmo;
}

/**
 * @brief Insert a page into the vmo
 *
 * @param off Offset into the vmo, in bytes
 * @param page struct page to insert
 * @return 0 on success, negative error codes (ENOMEM)
 */
struct page *vm_object::insert_page_unlocked(unsigned long off, struct page *page)
{
    auto ex = vm_pages.get(off >> PAGE_SHIFT);
    if (ex.has_value())
    {
        page_unref(page);
        page = (struct page *) ex.value();
        page_ref(page);
        return page;
    }

    if (int st0 = vm_pages.store(off >> PAGE_SHIFT, (unsigned long) page); st0 < 0)
        return nullptr;

    return page;
}

/**
 * @brief Fetch a page from a VM object
 *
 * @param vmo
 * @param off The offset inside the vm object
 * @param flags The valid flags are defined above (may populate, may not implicit cow)
 * @param ppage Pointer to where the struct page will be placed
 * @return The vm_status_t of the request
 */
vmo_status_t vmo_get(vm_object *vmo, size_t off, unsigned int flags, struct page **ppage)
{
    struct page *p = nullptr;

#if 1
    if (vmo->ino && !(vmo->flags & VMO_FLAG_DEVICE_MAPPING))
        WRITE_ONCE(vmo->size, cul::max(READ_ONCE(vmo->size), off + 1));
#endif

    if (off >= READ_ONCE(vmo->size))
        return VMO_STATUS_BUS_ERROR;

    do
    {
        auto ex = vmo->vm_pages.get(off >> PAGE_SHIFT);
        if (!ex.has_value())
            return VMO_STATUS_NON_EXISTENT;
        p = (struct page *) ex.value();

        if (!page_try_get(p))
            continue;
        auto ex2 = vmo->vm_pages.get(off >> PAGE_SHIFT);
        if (!ex2.has_value() || (struct page *) ex2.value() != p)
        {
            page_unref(p);
            continue;
        }

        break;
    } while (1);

    *ppage = p;
    return VMO_STATUS_OK;
}

/**
 * @brief Destroys the VMO, disregarding any refcount.
 * This should not be called arbitrarily and only in cases where it's certain
 * that we hold the only reference.
 *
 * @param vmo The VMO to be destroyed.
 */
void vmo_destroy(vm_object *vmo)
{
    // No need to hold the lock considering we're the last reference.
    delete vmo;
}

/**
 * @brief Maps a page into the VMO.
 *
 * @param off Offset of the page inside the VMO.
 * @param p Page to be mapped on the vmo.
 * @param vmo The VMO.
 * @return 0 on success, -1 on failure to map.
 */
int vmo_add_page(size_t off, struct page *p, vm_object *vmo)
{
    scoped_lock g{vmo->page_lock};
    if (!vmo->insert_page_unlocked(off, p))
        return -ENOMEM;
    p->pageoff = off >> PAGE_SHIFT;
    p->owner = vmo;
    return 0;
}

/**
 * @brief Maps a page into the VMO.
 *
 * @param off Offset of the page inside the VMO.
 * @param p Page to be mapped on the vmo.
 * @param vmo The VMO.
 * @return 0 on success, -1 on failure to map.
 */
struct page *vmo_add_page_safe(size_t off, struct page *p, vm_object *vmo)
{
    scoped_lock g{vmo->page_lock};
    return vmo->insert_page_unlocked(off, p);
}

/**
 * @brief Releases the vmo, and destroys it if it was the last reference.
 *
 * @param vmo The VMO to be unrefed.
 * @return True if it was destroyed, false if it's still alive.
 */
bool vmo_unref(vm_object *vmo)
{
    if (__atomic_sub_fetch(&vmo->refcount, 1, __ATOMIC_RELEASE) == 0)
    {
        vmo_destroy(vmo);
        return true;
    }

    return false;
}

static int vm_obj_get_pages(struct vm_object *obj, unsigned long start, unsigned long end,
                            struct page **batch, int batchlen)
{
    int batchidx = 0;
    scoped_lock g{obj->page_lock};
    radix_tree::cursor cursor = radix_tree::cursor::from_range(&obj->vm_pages, start, end);

    while (!cursor.is_end())
    {
        if (!batchlen--)
            break;
        struct page *page = (struct page *) cursor.get();
        /* Invariant: While page_lock is held, the refcount is consistent. */
        DCHECK_PAGE(page->ref > 0, page);
        batch[batchidx++] = page;
        page_ref(page);
        cursor.advance();
    }

    return batchidx;
}

static void vm_obj_truncate_out(struct vm_object *obj, struct page *const *batch, int batchlen)
{
    spin_lock(&obj->page_lock);
    for (int i = 0; i < batchlen; i++)
    {
        struct page *pg = batch[i];
        /* Not sure if we're doing the correct exclusion between truncation... */
        CHECK(pg->owner == obj);
        int st = obj->vm_pages.store(pg->pageoff, 0);
        CHECK(st == 0);
        /* Once we release this lock, other people trying to get a stable reference to this page
         * will re-check owner under the page lock. If it observes a pg->owner == original_vmobj,
         * it'll keep going without realizing this page is being/was truncated. So we need to
         * WRITE_ONCE pg->owner here. */
        WRITE_ONCE(pg->owner, nullptr);
    }

    spin_unlock(&obj->page_lock);
}

extern "C" void unmap_mapping_range(struct vm_object *mapping, loff_t begin, loff_t len,
                                    int even_cows);

#define VMOBJ_TRUNCATE_BATCH_SIZE 16
static int vmo_purge_pages(unsigned long start, unsigned long end,
                           struct vm_object *vmo) NO_THREAD_SAFETY_ANALYSIS
{
    /* TSA: Clang cries when looking at the batch locking code. It is provably correct */
    struct page *pagebatch[VMOBJ_TRUNCATE_BATCH_SIZE];
    int found = 0;

    /* Do an initial unmap of the pages in memory, before we have to do them one-by-one. This allows
     * the VM subsystem to efficienty clear these out from the page tables, minimizing lock traffic
     * and TLB flushes. */
    unmap_mapping_range(vmo, start, end - start, 1);
    /* We deal with pages, not offsets */
    start >>= PAGE_SHIFT;
    end >>= PAGE_SHIFT;
    end -= 1;
    while ((found = vm_obj_get_pages(vmo, start, end, pagebatch, VMOBJ_TRUNCATE_BATCH_SIZE)) > 0)
    {
        /* Start the next iteration from the following page */
        start = pagebatch[found - 1]->pageoff + 1;

        /* Lock all the pages (in a batch), then wait for writeback etc, then truncate them from the
         * page cache, then unlock. This requires minimal locking. Locking the page prevents races
         * between truncation and other operations that require a stable reference to the
         * pagecache (e.g mapping, writing and reading from disk). */
        for (int i = 0; i < found; i++)
        {
            lock_page(pagebatch[i]);
            CHECK_PAGE(pagebatch[i]->owner == vmo, pagebatch[i]);
            page_wait_writeback(pagebatch[i]);
        }

        vm_obj_truncate_out(vmo, pagebatch, found);

        for (int i = 0; i < found; i++)
        {
            /* Page has been truncated from the page cache, no writeback is ongoing, now unlock
             * and free. */
            struct page *old_p = pagebatch[i];

            /* Only bother unmapping if mapped. It's likely that if they were mapped, we dealt with
             * them earlier. */
            if (unlikely(page_mapcount(old_p) > 0))
                vmo->unmap_page(old_p->pageoff << PAGE_SHIFT);
            if (unlikely(page_test_clear_dirty(old_p)))
                filemap_unaccount_dirty(old_p, vmo);

            if (page_test_buffer(old_p))
            {
                /* This is not supposed to happen... */
                WARN_ON(!vmo->ops->release_folio(page_folio(old_p), GFP_KERNEL));
            }

            unlock_page(old_p);
            /* Unref it twice, once for the vm_obj_get_pages, and another for the page cache
             * reference */
            page_unref(old_p);
            dec_page_stat(old_p, NR_FILE);
            if (!vmo->ops->free_page)
                free_page(old_p);
            else
                vmo->ops->free_page(vmo, old_p);
        }
    }

    return 0;
}

static inline void vm_obj_assert_interval_tree(size_t pgoff, struct vm_area_struct *vma)
{
    const off_t vmregion_end = vma->vm_offset + (vma_pages(vma) << PAGE_SHIFT);
    DCHECK(vma->vm_objhead.start <= pgoff && vma->vm_objhead.end >= pgoff);
    DCHECK(vma->vm_offset <= (off_t) (pgoff << PAGE_SHIFT) &&
           vmregion_end > (off_t) (pgoff << PAGE_SHIFT));
    DCHECK((vma->vm_offset >> PAGE_SHIFT) == (off_t) vma->vm_objhead.start &&
           vma->vm_objhead.end == (vma->vm_offset >> PAGE_SHIFT) + vma_pages(vma) - 1);
}

/**
 * @brief Unmaps a single page from every mapping
 *
 * @param offset Offset of the page
 */
void vm_object::unmap_page(size_t offset)
{
    scoped_lock g{mapping_lock};
    struct vm_area_struct *vma;
    offset >>= PAGE_SHIFT;
    for_intervals_in_range(&mappings, vma, struct vm_area_struct, vm_objhead, offset, offset)
    {
        vm_obj_assert_interval_tree(offset, vma);
        vm_mmu_unmap(vma->vm_mm, (void *) (vma->vm_start + (offset << PAGE_SHIFT) - vma->vm_offset),
                     1, vma);
    }
}

static void unmap_vma_file_range(struct vm_area_struct *vma, size_t begin_pgoff, size_t end_pgoff)
{
    unsigned long unmap_begin, unmap_end;
    size_t vma_begin_pgoff = vma->vm_offset >> PAGE_SHIFT;
    size_t vma_end_pgoff;

    vma_end_pgoff = vma_begin_pgoff + vma_pages(vma);
    unmap_begin = vma->vm_start + (cul::max(vma_begin_pgoff, begin_pgoff) << PAGE_SHIFT);
    unmap_end = vma->vm_start + ((min(vma_end_pgoff, end_pgoff + 1)) << PAGE_SHIFT);
    vm_mmu_unmap(vma->vm_mm, (void *) unmap_begin, (unmap_end - unmap_begin) >> PAGE_SHIFT, vma);
}

extern "C" void unmap_mapping_range(struct vm_object *mapping, loff_t begin, loff_t len,
                                    int even_cows)
{
    struct vm_area_struct *vma;
    size_t begin_pgoff = begin >> PAGE_SHIFT;
    size_t hole_len = begin + cul::align_up2(len, PAGE_SIZE);
    size_t end_pgoff = begin_pgoff + (hole_len >> PAGE_SHIFT) - 1;

    WARN_ON(!even_cows);

    spin_lock(&mapping->mapping_lock);
    for_intervals_in_range(&mapping->mappings, vma, struct vm_area_struct, vm_objhead, begin_pgoff,
                           end_pgoff)
    {
        vm_obj_assert_interval_tree(begin_pgoff, vma);
        unmap_vma_file_range(vma, begin_pgoff, end_pgoff);
    }
    spin_unlock(&mapping->mapping_lock);
}

void vm_obj_try_to_unmap(struct vm_object *obj, struct page *page)
{
    scoped_lock g{obj->mapping_lock};
    size_t offset = page->pageoff;
    struct vm_area_struct *vma;
    for_intervals_in_range(&obj->mappings, vma, struct vm_area_struct, vm_objhead, offset, offset)
    {
        vm_obj_assert_interval_tree(offset, vma);
        try_to_unmap_one(page, vma, (vma->vm_start + (offset << PAGE_SHIFT) - vma->vm_offset));
    }
}

/**
 * @brief Increments the reference counter on the VMO.
 *
 * @param vmo The VMO.
 */
void vmo_ref(vm_object *vmo)
{
    __atomic_add_fetch(&vmo->refcount, 1, __ATOMIC_ACQUIRE);
}

/**
 * @brief Registers a new mapping on the VMO.
 * Does not take the lock.
 *
 * @param vmo The target VMO.
 * @param region The mapping's region.
 */
void vmo_assign_mapping_locked(struct vm_object *vmo, struct vm_area_struct *vma)
{
    DCHECK(spin_lock_held(&vmo->mapping_lock));
    vma->vm_objhead.start = vma->vm_offset >> PAGE_SHIFT;
    vma->vm_objhead.end = (vma->vm_offset >> PAGE_SHIFT) + vma_pages(vma) - 1;
    interval_tree_insert(&vmo->mappings, &vma->vm_objhead);
}

/**
 * @brief Registers a new mapping on the VMO.
 *
 * @param vmo The target VMO.
 * @param region The mapping's region.
 */
void vmo_assign_mapping(vm_object *vmo, vm_area_struct *vma)
{
    scoped_lock g{vmo->mapping_lock};
    vmo_assign_mapping_locked(vmo, vma);
}

/**
 * @brief Removes a mapping from the VMO
 * Does not take the lock
 * @param vmo The target vm object
 * @param vma The VMA
 */
void vmo_remove_mapping_locked(struct vm_object *vmo, struct vm_area_struct *vma)
{
    DCHECK(spin_lock_held(&vmo->mapping_lock));
    interval_tree_remove(&vmo->mappings, &vma->vm_objhead);
}

/**
 * @brief Removes a mapping on the VMO.
 *
 * @param vmo The target VMO.
 * @param region The mapping's region.
 */
void vmo_remove_mapping(vm_object *vmo, vm_area_struct *region)
{
    scoped_lock g{vmo->mapping_lock};
    vmo_remove_mapping_locked(vmo, region);
}

void vm_obj_reassign_mapping(struct vm_object *vm_obj, struct vm_area_struct *vma)
{
    DCHECK(spin_lock_held(&vm_obj->mapping_lock));
    interval_tree_remove(&vm_obj->mappings, &vma->vm_objhead);
    vma->vm_objhead.start = vma->vm_offset >> PAGE_SHIFT;
    vma->vm_objhead.end = (vma->vm_offset >> PAGE_SHIFT) + vma_pages(vma) - 1;
    interval_tree_insert(&vm_obj->mappings, &vma->vm_objhead);
}

/**
 * @brief Determines whether or not the VMO is currently being shared.
 *
 * @param vmo The VMO.
 * @return True if it is, false if not.
 */
bool vmo_is_shared(vm_object *vmo)
{
    return vmo->refcount != 1;
}

/**
 * @brief Punches a hole into the given vmo, using the optional parameter `func` as a free page
 * callback.
 *
 * @param vmo The VMO
 * @param start The start of the hole
 * @param length The length of the hole
 * @param func The function callback for freeing pages, IS OPTIONAL
 * @return int 0 on success, negative error codes
 */
int vmo_punch_range(vm_object *vmo, unsigned long start, unsigned long length)
{
    return vmo_purge_pages(start, start + length, vmo);
}

static void vm_obj_truncate_page(struct vm_object *obj, struct page *page, size_t offset,
                                 size_t len)
{
    if (obj->ops->truncate_partial)
        obj->ops->truncate_partial(obj, page, offset, len);
    /* Zero out the truncated bit */
    u8 *start = (u8 *) PAGE_TO_VIRT(page) + offset;
    memset(start, 0, len);
    flush_dcache_folio(page_folio(page));
}

static void vm_obj_truncate_up(struct vm_object *obj, size_t new_size)
{
    /* Check if 1) both sizes land on the same page and 2) both sizes land on different blocks. If
     * so, we need to clean the page in the VM. */
    struct inode *inode = obj->ino;
    unsigned long bsize = inode->i_sb->s_block_size;
    unsigned long old_size = obj->size;

    /* We don't need to clean the page ever, for PAGE_SIZE blocks */
    if (bsize == PAGE_SIZE || (new_size & -PAGE_SIZE) != (old_size & -PAGE_SIZE))
        return;

    if ((old_size & -bsize) < (new_size & -bsize))
    {
        struct page *page;
        vmo_status_t status = vmo_get(obj, new_size & -PAGE_SIZE, 0, &page);
        if (status == VMO_STATUS_OK)
        {
            lock_page(page);
            if (page->owner == obj)
                vm_obj_clean_page(obj, page);
            unlock_page(page);
            page_unref(page);
        }
    }
}

/**
 * @brief Truncates the VMO.
 *
 * @param vmo The VMO to be truncated.
 * @param size The desired size.
 * @param flags Flags; Valid flags:
 *        VMO_TRUNCATE_DONT_PUNCH: Don't bother punching the range if we truncate
 *                                 the file to a smaller size.
 * @return 0 on success, negative error codes.
 */
int vmo_truncate(vm_object *vmo, unsigned long size, unsigned long flags)
{
    scoped_lock g{vmo->page_lock};

    if (size == vmo->size)
        return 0;

    if (size < vmo->size)
    {
        /* Truncating down. Release pages from the page cache */
        auto hole_start = cul::align_up2(size, PAGE_SIZE);
        unsigned long hole_end = cul::align_up2(vmo->size, PAGE_SIZE);
        /* Ugh, this is ugly and possibly unsafe. We've already locked up there... */
        g.unlock();
        vmo_purge_pages(hole_start, hole_end, vmo);

        if (size & (PAGE_SIZE - 1))
        {
            /* If we have some size between i_size and the vmo's page aligned size, take care of
             * cleaning that bit up. */
            struct page *page;
            unsigned long page_offset = size & -PAGE_SIZE;
            unsigned int in_page_off = size & (PAGE_SIZE - 1);
            DCHECK(in_page_off <= PAGE_SIZE);
            for (;;)
            {
                vmo_status_t st = vmo_get(vmo, page_offset, 0, &page);
                if (st != VMO_STATUS_OK)
                    break;
                /* Truncate in-page from actual_size to PAGE_SIZE */
                lock_page(page);
                if (page->owner != vmo)
                {
                    /* Truncated already, retry */
                    unlock_page(page);
                    page_unref(page);
                    continue;
                }

                vm_obj_truncate_page(vmo, page, in_page_off, PAGE_SIZE - in_page_off);
                unlock_page(page);
                page_unref(page);
                break;
            }
        }

        g.lock();
    }
    else
    {
        g.unlock();
        vm_obj_truncate_up(vmo, size);
        g.lock();
    }

    vmo->size = size;
    return 0;
}

vm_object::~vm_object()
{
    vmo_truncate(this, 0, 0);
}

void vm_obj_clean_page(struct vm_object *obj, struct page *page)
{
    scoped_lock g{obj->mapping_lock};
    struct vm_area_struct *vma;
    unsigned long offset = page->pageoff;
    for_intervals_in_range(&obj->mappings, vma, struct vm_area_struct, vm_objhead, offset, offset)
    {
        vm_obj_assert_interval_tree(offset, vma);
        vm_wp_page(vma->vm_mm, (void *) (vma->vm_start + (offset << PAGE_SHIFT) - vma->vm_offset));
    }
}

bool vm_obj_remove_page(struct vm_object *obj, struct page *page)
{
    bool success = false;
    DCHECK_PAGE(page_locked(page), page);
    DCHECK_PAGE(page_vmobj(page) == obj, page);
    DCHECK_PAGE(page->ref != 0, page);
    DCHECK_PAGE(page_mapcount(page) == 0, page);

    unsigned int expected_refs = 2 + (page_mapcount(page) > 0);

    spin_lock(&obj->page_lock);
    if (!page_ref_freeze(page, expected_refs))
        goto out;
    obj->vm_pages.store(page_pgoff(page), 0);
    if (page_test_swap(page))
        swap_unset_swapcache(swpval_to_swp_entry(page->priv));
    page->owner = NULL;
    success = true;
out:
    spin_unlock(&obj->page_lock);
    return success;
}

long vm_obj_get_page_references(struct vm_object *obj, struct page *page, unsigned int *vm_flags)
{
    scoped_lock g{obj->mapping_lock};
    struct vm_area_struct *vma;
    unsigned long offset = page->pageoff;
    long refs = 0;

    if (vm_flags)
        *vm_flags = 0;

    for_intervals_in_range(&obj->mappings, vma, struct vm_area_struct, vm_objhead, offset, offset)
    {
        vm_obj_assert_interval_tree(offset, vma);
        refs += mmu_get_clear_referenced(
            vma->vm_mm, (void *) (vma->vm_start + (offset << PAGE_SHIFT) - vma->vm_offset), page);
        if (vm_flags)
            *vm_flags |= vma->vm_flags;
    }

    return refs;
}
