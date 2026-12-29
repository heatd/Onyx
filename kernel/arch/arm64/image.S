/*
 * Copyright (c) 2022 - 2026 Pedro Falcato
 * This file is part of Onyx, and is released under the terms of the GPLv2 License
 * check LICENSE at the root directory for more information
 *
 * SPDX-License-Identifier: GPL-2.0-only
 */
#include <onyx/arm64/mmu.h>
.section .text
.global __cxa_atexit
__cxa_atexit:
    mov x0, 0
    ret

.section .boot, "ax"

#include <onyx/image.h>

.global entry_point
.type entry_point,@function
entry_point:
    /* Header time! */
    b entry
    /* Code 1 - unused */
    .long 0
    .quad PHYS_BASE
    .quad __kernel_size
    .quad (1 << 3) /* flags. bit 3 = anywhere in physical memory, 2MB aligned */
    /* Reserved */
    .quad 0 
    .quad 0
    .quad 0
    .ascii ARM64_IMAGE_MAGIC
    .long 0

entry:
    mrs x9, sctlr_el1
    orr x9, x9, #(1 << 15) /* UCT: allow CTR_EL0 to be accessed from EL0 without trapping */
    orr x9, x9, #(1 << 26) /* UCI: Allow cache maintenance (dc, ic) from EL0 */
    orr x9, x9, #(1 << 23) /* SPAN */
    orr x9, x9, #(1 << 12) /* Instruction cacheability */
    orr x9, x9, #(1 << 4)
    orr x9, x9, #(1 << 3) /* Alignment check for the stack at EL0 and 1 */
    orr x9, x9, #(1 << 2) /* Data cacheability */
    bic x9, x9, #(1 << 1) /* No alignment checking for data accesses at EL0 and 1 */
    msr sctlr_el1, x9
    adrp x1, stack_top
    add x1, x1, :lo12:stack_top
    mov sp, x1
    sub sp, sp, #16
    # Save the device tree
    str x0, [sp, #-16]
    adrp x0, boot_page_tables
    add x0, x0, :lo12:boot_page_tables
    # Get the load address (PC-relative adrp to the head of the kernel image)
    adrp x1, entry_point
    add x1, x1, :lo12:entry_point

    # Invalidate the TLB before setting it up
    tlbi    vmalle1is
    dsb     sy
    isb

    bl arm64_setup_mmu
    ldr x6, =.mmu_enabled
    blr x6
.mmu_enabled:
    ldr x0, [sp, #-16]
    # Use the virtual address of the stack
    ldr x1, =stack_top
    mov sp, x1

    ldr x1, =percpu_base
    msr tpidr_el1, x1

    // Enable FPU and Advanced SIMD access
    mrs    x1, cpacr_el1
    mov    x2, #(3 << 20)
    orr    x2, x1, x2
    msr    cpacr_el1, x2

    bl kernel_entry

    bl runtime_call_constructors
	# x0 = cpu nr
	mov x0, xzr
	bl init_ssp_for_cpu

	bl kernel_main

.wait:
    wfi
    b .wait

.global arm64_secondary_entry
arm64_secondary_entry:
    /* stack at x0 */
    mrs x9, sctlr_el1
    orr x9, x9, #(1 << 15) /* UCT: allow CTR_EL0 to be accessed from EL0 without trapping */
    orr x9, x9, #(1 << 26) /* UCI: Allow cache maintenance (dc, ic) from EL0 */
    orr x9, x9, #(1 << 23) /* SPAN */
    orr x9, x9, #(1 << 12) /* Instruction cacheability */
    orr x9, x9, #(1 << 4)
    orr x9, x9, #(1 << 3) /* Alignment check for the stack at EL0 and 1 */
    orr x9, x9, #(1 << 2) /* Data cacheability */
    bic x9, x9, #(1 << 1) /* No alignment checking for data accesses at EL0 and 1 */
    msr sctlr_el1, x9

    tlbi    vmalle1is
    dsb     sy
    isb

    ldr x1, =MMU_MAIR
    msr mair_el1, x1
    isb

    ldr x1, =TCR_EARLY_BOOT
    msr tcr_el1, x1
    isb

    adrp x1, boot_page_tables
    add x1, x1, :lo12:boot_page_tables
    msr ttbr0_el1, x1
    add x1, x1, 4096
    msr ttbr1_el1, x1
    isb

    mrs x1, sctlr_el1
    orr x1, x1, #(1 << 0)
    msr sctlr_el1, x1
    isb

    ldr x6, =1f
    blr x6
1:
    /* yay, MMU is on. now, lets grab the actual stack and do useful things. */
    mov sp, x0

    /* Load the actual page table for kernel space from boot_pt. This needs to be
     * done before we start poking at sp, which is vmalloc space and thus not mapped
     * in the bootstrap page table. */
    ldr x1, =boot_pt
    ldr x1, [x1]
    msr ttbr1_el1, x1
    tlbi vmalle1is
    dsb sy
    isb

    /* The percpu base is the first word on the stack */
    ldr x0, [sp, #-8]
    msr tpidr_el1, x0

    // Enable FPU and Advanced SIMD access
    mrs    x1, cpacr_el1
    mov    x2, #(3 << 20)
    orr    x2, x1, x2
    msr    cpacr_el1, x2

    mrs x0, tpidr_el1
    ldr x1, =current_thread
    add x0, x0, x1
    ldr x0, [x0]
    msr sp_el0, x0

    /* grab the cpu number and set up the stack protector */
    ldr x0, =cpu_nr
    mrs x1, tpidr_el1
    add x1, x1, x0
    ldr x0, [x1]
    bl init_ssp_for_cpu
    /* Ditch the old bootstrap TTBR0 state */
    bl clear_user_ttbr0
    bl smpboot_main
1:
    wfi
    b 1b

.section .bss
.balign 16
stack_bottom:
.skip 4096 * 4
stack_top:
