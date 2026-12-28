arm64-y:= elf.o image.o fpu.o copy_user.o stubs.o vdso_helper.o mmu.o \
early_mmu.o virt-uart.o entry.o traps.o interrupts.o pgtable.o usercopy.o \
thread.o switch.o timer.o irq.o syscall.o process.o signal.o asid.o psci.o \
smp.o cache.o

obj-y+= $(patsubst %, arch/arm64/%, $(arm64-y))

arch/arm64/vdso_helper.o: arch/arm64/vdso_helper.S onyx-vdso.so.0 .config
		$(CC) -c $(CFLAGS) $(CPPFLAGS) -o $@ $<
