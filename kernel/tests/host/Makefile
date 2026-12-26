TEST_PROGS:=pci_tests

K:=../..

CC      := clang
CXX     := clang++
RESDIR  := $(shell $(CC) -print-resource-dir)
# The kernel uses a handful of freestanding libstdc++ headers (<type_traits>, <utility>).
GXXVER  := $(shell g++ -dumpversion)
GXXINC  := /usr/include/c++/$(GXXVER)
GXXARCH := $(shell g++ -dumpmachine)

# ASan errors are recoverable so one bad test doesn't take the whole run with it (the gtest
# runner turns each report into a test failure; the fuzzer still halts on the first one).
SANFLAGS := -fsanitize=address,undefined -fno-sanitize-recover=undefined -fsanitize-recover=address

# Flags for everything compiled against kernel headers ("kernel side"). Kernel functions that
# share a name with a libc function get renamed, so they don't interpose libc for the sanitizer
# runtimes and gtest.
KCPPFLAGS := -nostdinc -isystem $(GXXINC) -isystem $(GXXINC)/$(GXXARCH) -isystem $(RESDIR)/include \
	-isystem $(K)/lib/libk/include \
	-Iinclude -I$(K)/include -Iinclude/onyx/host/include -I$(K)/include/onyx/generic \
	-Iharness -imacros include/onyx/config.h \
	-D__onyx__ -U__linux__ -U__linux -Ulinux -U__gnu_linux__ \
	-D__is_onyx_kernel -D_POSIX_C_SOURCE -D_BSD_SOURCE -D_GNU_SOURCE \
	-D_GLIBCXX_INCLUDE_NEXT_C_HEADERS -D'__GLIBC_PREREQ(maj,min)=0' -D__HOST_TEST__ \
	-Dsched_yield=host_sched_yield -Darc4random=host_arc4random -D__assert_fail=host_assert_fail
KFLAGS := -g -O1 -fno-omit-frame-pointer -ffreestanding -fbuiltin -fno-pic \
	-Wall -Wno-unused-parameter -Wno-unused-function -Wno-address-of-packed-member \
	-Wno-missing-field-initializers -Wno-unknown-attributes -Wno-gnu-designator \
	-Wno-c99-designator -Wno-invalid-offsetof -Wno-unused-private-field \
	-Wno-null-pointer-arithmetic -Wno-deprecated-declarations -Wno-deprecated-volatile \
	-Wno-return-type-c-linkage \
	$(SANFLAGS) -fsanitize=fuzzer-no-link
LDFLAGS := -lgtest

O:=build
Q?=@

ifeq ($(COVERAGE),1)
O := build-cov
EXE := -cov
KFLAGS += -fprofile-instr-generate -fcoverage-mapping
LDFLAGS += -fprofile-instr-generate
endif

KDIR:=$(O)/kernel
SHIMDIR:=$(O)/shim

KCXXFLAGS := -std=c++20 -fno-rtti -fno-exceptions
KCFLAGS   := -std=gnu11

# Generic device model bits (bus_add_device, etc). sysfs itself is stubbed in shim/.
CORE_KOBJS:=kernel/dev.o

PCI_KOBJS:=drivers/pci/pci_bus.o drivers/pci/pci.o drivers/pci/pcie.o drivers/pci/pci-msi.o drivers/pci/power.o

SHIM_RAWOBJS:=shim/kernel.o shim/kunit.o
PCI_TEST_RAWOBJS:=pci_tests/fake_pci.o pci_tests/resource.o pci_tests/topology.o
RUNNER_OBJ:=$(O)/runner/main.o

CORE_OBJS:=$(patsubst %, $(KDIR)/%, $(CORE_KOBJS))
PCI_OBJS:=$(patsubst %, $(KDIR)/%, $(PCI_KOBJS))
SHIM_OBJS:=$(patsubst %, $(SHIMDIR)/%, $(SHIM_RAWOBJS))
PCI_TEST_OBJS:=$(patsubst %, $(O)/%, $(PCI_TEST_RAWOBJS))

OBJS_pci_tests:=$(PCI_OBJS) $(CORE_OBJS) $(SHIM_OBJS) $(PCI_TEST_OBJS)

all: $(TEST_PROGS)

$(KDIR)/%.o: $(K)/%.cpp
	$(Q)mkdir -p $(dir $@)
	$(Q)$(CXX) -c $< -o $@ -MMD $(KCXXFLAGS) $(KFLAGS) $(KCPPFLAGS)

$(SHIMDIR)/shim/%.o: shim/%.cpp
	$(Q)mkdir -p $(dir $@)
	$(Q)$(CXX) -c $< -o $@ -MMD $(KCXXFLAGS) $(KFLAGS) $(KCPPFLAGS)

# Tests are built against kernel headers, like the shims
$(O)/pci_tests/%.o: pci_tests/%.cpp
	$(Q)mkdir -p $(dir $@)
	$(Q)$(CXX) -c $< -o $@ -MMD $(KCXXFLAGS) $(KFLAGS) $(KCPPFLAGS)

# Test programs share their name with their source directory, so they need to be phony
$(TEST_PROGS): %: bin/%$(EXE)

.SECONDEXPANSION:
$(patsubst %, bin/%$(EXE), $(TEST_PROGS)): bin/%$(EXE): $(RUNNER_OBJ) $$(OBJS_$$*)
	$(Q)mkdir -p bin/
	$(Q)$(CXX) $^ -o $@ $(KCXXFLAGS) $(KFLAGS) $(KCPPFLAGS) $(LDFLAGS) $(SANFLAGS)

# The gtest runner is the only thing built against the host's libc/libstdc++.
$(RUNNER_OBJ): runner/main.cpp include/host/bridge.h
	@mkdir -p $(dir $@)
	@echo "  CXX     $< (host)"
	$(Q)$(CXX) -c $< -o $@ -std=c++20 -g -O1 $(SANFLAGS) -Iinclude

COV_SRCS := $(K)/drivers/pci/pci_bus.cpp $(K)/drivers/pci/pci.cpp
# %m: one profile, merged across the forked children
COV_ARGS := ./bin/pci_tests-cov -instr-profile=build-cov/pci_tests.profdata $(COV_SRCS)

pci-coverage:
	$(MAKE) COVERAGE=1 pci_tests
	@rm -rf build-cov/profiles
	-LLVM_PROFILE_FILE=build-cov/profiles/pci_tests-%m.profraw ./bin/pci_tests-cov > build-cov/tests.log 2>&1
	@grep -E '^\[  (PASSED|FAILED)  \] [0-9]' build-cov/tests.log || true
	llvm-profdata merge -sparse build-cov/profiles/*.profraw -o build-cov/pci_tests.profdata
	llvm-cov report $(COV_ARGS)
	llvm-cov show -format=html -output-dir=build-cov/html $(COV_ARGS)

check: $(TEST_PROGS)
	$(Q)for t in $(TEST_PROGS); do ./bin/$$t$(EXE) || exit 1; done

clean:
	$(Q)rm -rf $(O)/ bin/

.PHONY: all check clean $(TEST_PROGS)
-include $(shell find $(O) -name '*.d' 2>/dev/null)
