/*
 * Copyright (c) 2022 - 2026 Pedro Falcato
 * This file is part of Onyx, and is released under the terms of the GPLv2 License
 * check LICENSE at the root directory for more information
 *
 * SPDX-License-Identifier: GPL-2.0-only
 */

.section .text

#define STRUCT_REGS_SIZE 288

.macro save_regs el
    sub sp, sp, #48
    stp x28, x29, [sp, #-16]!
    stp x26, x27, [sp, #-16]!
    stp x24, x25, [sp, #-16]!
    stp x22, x23, [sp, #-16]!
    stp x20, x21, [sp, #-16]!
    stp x18, x19, [sp, #-16]!
    stp x16, x17, [sp, #-16]!
    stp x14, x15, [sp, #-16]!
    stp x12, x13, [sp, #-16]!
    stp x10, x11, [sp, #-16]!
    stp x8, x9, [sp, #-16]!
    stp x6, x7, [sp, #-16]!
    stp x4, x5, [sp, #-16]!
    stp x2, x3, [sp, #-16]!
    stp x0, x1, [sp, #-16]!

.if \el == 0
    mrs x3, sp_el0
.else
    add x3, sp, #STRUCT_REGS_SIZE
.endif
    mrs x1, elr_el1
    mrs x2, spsr_el1

    stp x30, x3, [sp, #240]
    stp x1, x2, [sp, #256]
    mov x1, -1
    /* orig_x0, syscall_nr */
    stp x0, x1, [sp, #272]
    /* IRQs are off. Set sp_el0 to the current task (that's stored in pcpu
     * data). This is a nice handy shortcut, since accessing pcpu data cheaply
     * and atomically is very hard. */
    mrs x0, tpidr_el1
    ldr x1, =current_thread
    add x0, x0, x1
    ldr x0, [x0]
    msr sp_el0, x0
.endm

.macro restore_regs el
    ldp x30, x0, [sp, #240]
    ldp x1, x2, [sp, #256]
.if \el == 0
    msr sp_el0, x0
.endif
    msr elr_el1, x1
    msr spsr_el1, x2

    ldp x0, x1, [sp], #16
    ldp x2, x3, [sp], #16
    ldp x4, x5, [sp], #16
    ldp x6, x7, [sp], #16
    ldp x8, x9, [sp], #16
    ldp x10, x11, [sp], #16
    ldp x12, x13, [sp], #16
    ldp x14, x15, [sp], #16
    ldp x16, x17, [sp], #16
    ldp x18, x19, [sp], #16
    ldp x20, x21, [sp], #16
    ldp x22, x23, [sp], #16
    ldp x24, x25, [sp], #16
    ldp x26, x27, [sp], #16
    ldp x28, x29, [sp], #16

    add sp, sp, #48
.endm

.global arm64_exception_vector_table
.balign 0x800
arm64_exception_vector_table:
curr_el_sp0_sync:
    save_regs 1
    mov x0, sp
    bl arm64_exception_sync
    b arm64_exception_out_el1
.balign 0x80
curr_el_sp0_irq:
    save_regs 1
    mov x0, sp
    bl arm64_exception_irq
    b arm64_exception_out_el1
.balign 0x80
curr_el_sp0_fiq:
    save_regs 1
    mov x0, sp
    bl arm64_exception_fiq
    b arm64_exception_out_el1
.balign 0x80
curr_el_sp0_serror:
    save_regs 1
    mov x0, sp
    bl arm64_exception_serror
    b arm64_exception_out_el1
.balign 0x80
curr_el_spx_sync:
    save_regs 1
    mov x0, sp
    bl arm64_exception_sync
    b arm64_exception_out_el1
.balign 0x80
curr_el_spx_irq:
    save_regs 1
    mov x0, sp
    bl arm64_exception_irq
    b arm64_exception_out_el1
.balign 0x80
curr_el_spx_fiq:
    save_regs 1
    mov x0, sp
    bl arm64_exception_fiq
    b arm64_exception_out_el1
.balign 0x80
curr_el_spx_serror:
    save_regs 1
    mov x0, sp
    bl arm64_exception_serror
    b arm64_exception_out_el1
.balign 0x80
lower_el_a64_spx_sync:
    save_regs 0
    mov x0, sp
    bl arm64_exception_sync
    b arm64_exception_out_el0
.balign 0x80
lower_el_a64_spx_irq:
    save_regs 0
    mov x0, sp
    bl arm64_exception_irq
    b arm64_exception_out_el0
.balign 0x80
lower_el_a64_spx_fiq:
    save_regs 0
    mov x0, sp
    bl arm64_exception_fiq
    b arm64_exception_out_el0
.balign 0x80
lower_el_a64_spx_serror:
    save_regs 0
    mov x0, sp
    bl arm64_exception_serror
    b arm64_exception_out_el0
lower_el_a32_spx_sync:
    save_regs 0
    mov x0, sp
    bl arm64_exception_sync
    b arm64_exception_out_el0
.balign 0x80
lower_el_a32_spx_irq:
    save_regs 0
    mov x0, sp
    bl arm64_exception_irq
    b arm64_exception_out_el0
.balign 0x80
lower_el_a32_spx_fiq:
    save_regs 0
    mov x0, sp
    bl arm64_exception_fiq
    b arm64_exception_out_el0
.balign 0x80
lower_el_a32_spx_serror:
    save_regs 0
    mov x0, sp
    bl arm64_exception_serror
    b arm64_exception_out_el0

.balign 16
arm64_exception_out_el1:
    msr daifset, #3
    restore_regs 1
    eret
.balign 16
arm64_exception_out_el0:
    msr daifset, #3
    restore_regs 0
    eret

.global ret_from_fork_asm
.type ret_from_fork_asm, @function
ret_from_fork_asm:
    bl ret_from_fork
    b arm64_exception_out_el0

/* extern "C"
[[noreturn]]
void arm64_context_switch(thread *prev **x0** , unsigned char *stack **x1**);
*/
.global arm64_context_switch
.type arm64_context_switch, @function
arm64_context_switch:
	/* First thing to do: switch the sp */
	/* Then we can try to put the thread */
	mov sp, x1
	bl finish_switch
    ldr x0, [sp, #264]
    tst x0, #0xf
    b.eq arm64_exception_out_el0
    b arm64_exception_out_el1

.global platform_yield
.type platform_yield,@function
platform_yield:
.cfi_startproc
    /* Disable interrupts before messing with elr/spsr */
    msr daifset, #3
	/* Basically we need to set up an IRQ frame on the stack.
	 * For future reference consult include/onyx/registers.h
	*/
    msr elr_el1, lr
    /* Load a spsr with EL1h (since we're in the kernel). */
    mov x0, #0b0101
    msr spsr_el1, x0
	save_regs 1
    mov x0, sp
	bl sched_schedule
	mov sp, x0
    b arm64_exception_out_el1
.cfi_endproc

/* int return_from_execve(void *entry, void *stack) */
.global return_from_execve
.type return_from_execve,@function
return_from_execve:
    msr daifset, #3
    msr elr_el1, x0
    mov x20, x1
    bl arm64_current_stack_top
    /* Unwind the current sp to the top of the stack, so userspace traps after us go well. */
    mov sp, x0
    msr sp_el0, x20
    msr spsr_el1, xzr
    mov x2, xzr
    mov x3, xzr
    mov x4, xzr
    mov x5, xzr
    mov x6, xzr
    mov x7, xzr
    mov x8, xzr
    mov x9, xzr
    mov x10, xzr
    mov x11, xzr
    mov x12, xzr
    mov x13, xzr
    mov x14, xzr
    mov x15, xzr
    mov x16, xzr
    mov x17, xzr
    mov x18, xzr
    mov x19, xzr
    mov x20, xzr
    mov x21, xzr
    mov x22, xzr
    mov x23, xzr
    mov x24, xzr
    mov x25, xzr
    mov x26, xzr
    mov x27, xzr
    mov x28, xzr
    mov x29, xzr
    mov x30, xzr
    mov x0, xzr
    mov x1, xzr
    eret
