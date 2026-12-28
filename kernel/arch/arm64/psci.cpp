/*
 * Copyright (c) 2026 Pedro Falcato
 * This file is part of Onyx, and is released under the terms of the GPLv2 License
 * check LICENSE at the root directory for more information
 *
 * SPDX-License-Identifier: GPL-2.0-only
 */
#define pr_fmt(fmt) "psci: " fmt
#include <stdio.h>

#include <onyx/arm64/smp.h>
#include <onyx/device_tree.h>
#include <onyx/init.h>

static const char *psci_compatible_ids[] = {"arm,psci-1.0", "arm,psci-0.2", "arm,psci", nullptr};
static int psci_version;

enum psci_method
{
    PSCI_SMC = 0,
    PSCI_HVC,
};

static enum psci_method psci_method;

static inline long psci_call(unsigned long function_id, unsigned long arg1, unsigned long arg2,
                             unsigned long arg3)
{
    register unsigned long x0 asm("x0") = function_id;
    register unsigned long x1 asm("x1") = arg1;
    register unsigned long x2 asm("x2") = arg2;
    register unsigned long x3 asm("x3") = arg3;

    /* On SMCCC 1.0, whether x4-x17 are preserved is unpredictable. Call arguments (x0-x3) aren't
     * preseved. Newer revisions of the SMCCC rectified this, but being prepared for the worst is
     * portable. */

#define SMCCC_CLOBBERS                                                                          \
    "x4", "x5", "x6", "x7", "x8", "x9", "x10", "x11", "x12", "x13", "x14", "x15", "x16", "x17", \
        "memory", "cc"
    // clang-format off
    if (psci_method == PSCI_SMC)
        __asm__ __volatile__("smc #0" : "+r"(x0), "+r"(x1), "+r"(x2), "+r"(x3) :: SMCCC_CLOBBERS);
    else
        __asm__ __volatile__("hvc #0" : "+r"(x0), "+r"(x1), "+r"(x2), "+r"(x3) :: SMCCC_CLOBBERS);
    // clang-format on
    return x0;
}

#define PSCI_CPU_ON   0xc4000003
#define PSCI_VERSION  0x84000000
#define PSCI_FEATURES 0x8400000a

enum psci_errors
{
    PSCI_SUCCESS = 0,
    PSCI_NOT_SUPPORTED = -1,
    PSCI_INVALID_PARAMETERS = -2,
    PSCI_DENIED = -3,
    PSCI_ALREADY_ON = -4,
    PSCI_ON_PENDING = -5,
    PSCI_INTERNAL_FAILURE = -6,
    PSCI_NOT_PRESENT = -7,
    PSCI_DISABLED = -8,
    PSCI_INVALID_ADDRESS = -9,
};

static struct psci_info
{
    unsigned long cpu_on;
    bool supports_cpu_on;
} psci_info;

enum psci_version
{
    PSCI_VERSION_0_1 = 1,
    PSCI_VERSION_0_2 = 2,
    PSCI_VERSION_1_0 = 10,
};

static int psci_detected_version(device_tree::node *node)
{
    int length, i = 0, version = PSCI_VERSION_0_1;
    const char *s = (const char *) node->get_property("compatible", &length);

    CHECK(s);
    while (i < length)
    {
        size_t string_size = strnlen(s, length - i);
        std::string_view compat_str{s, string_size};
        s += string_size + 1;
        i += string_size + 1;

        if (compat_str == "arm,psci-1.0")
            version = cul::max(version, (int) PSCI_VERSION_1_0);
        else if (compat_str == "arm,psci-0.2")
            version = cul::max(version, (int) PSCI_VERSION_0_2);
    }

    pr_info("assuming compatible PSCI version %d.%d (@ %s)\n", version / 10, version % 10,
            node->name.c_str());
    return version;
}

static enum psci_method psci_get_method(device_tree::node *node)
{
    int len;
    const char *method = (const char *) node->get_property("method", &len);

    if (!method)
    {
        pr_warn("no psci method? assuming SMC...\n");
        return PSCI_SMC;
    }

    if (!strcmp(method, "smc"))
        return PSCI_SMC;
    else if (!strcmp(method, "hvc"))
        return PSCI_HVC;
    else
        pr_warn("unknown psci method property '%s', assuming SMC...\n", method);
    return PSCI_SMC;
}

static void psci_find_functions(device_tree::node *node)
{
    u32 function_id;
    int err;
    if (err = node->get_property<u32>("cpu_on", &function_id); err == 0)
    {
        psci_info.supports_cpu_on = true;
        psci_info.cpu_on = function_id;
        pr_warn("found cpu_on = <%x>\n", function_id);
    }
}

static void psci_standard_init(void)
{
    long version;

    psci_info.cpu_on = PSCI_CPU_ON;
    psci_info.supports_cpu_on = true;

    version = psci_call(PSCI_VERSION, 0, 0, 0);
    if (version < 0)
    {
        pr_err("unexpected PSCI error %ld\n", version);
        return;
    }
    /* Lets get the real PSCI version (that's not exposed to us via the device tree) */
    pr_warn("found PSCI_VERSION %d.%d\n", ((u32) version) >> 16, ((u32) version) & 0xffff);
}

static int psci_boot_cpu(unsigned long mpidr, unsigned long entry, unsigned long context)
{
    long err = psci_call(psci_info.cpu_on, mpidr, entry, context);

    if (err < 0)
    {
        pr_err("failed to wake cpu (mpidr %lx): %ld\n", mpidr, err);
        return -EIO;
    }

    return 0;
}

const struct arm64_smp_ops psci_smp_ops = {
    .name = "psci",
    .boot_cpu = psci_boot_cpu,
};

static void psci_autodetect(device_tree::node *node)
{
    /* PSCI version 0.1 get their optional calls straight from the device tree, and do not support
     * PSCI_FEATURES. PSCI version 0.2+ function ids are hardcoded by the specification. */
    if (psci_version < PSCI_VERSION_0_2)
        psci_find_functions(node);
    else
        psci_standard_init();

    if (psci_info.supports_cpu_on)
        arm64_set_smp_ops(&psci_smp_ops);
}

static int psci_probe(struct device *dev)
{
    device_tree::node *node = (device_tree::node *) dev;

    if (psci_version != 0)
    {
        /* Weird, we've seen a PSCI version before. */
        pr_warn("duplicate psci node in the DT?\n");
        return -EIO;
    }
    psci_version = psci_detected_version(node);
    psci_method = psci_get_method(node);
    psci_autodetect(node);
    return 0;
}

static struct driver psci_driver = {
    .name = "psci",
    .devids = psci_compatible_ids,
    .probe = psci_probe,
    .bus_type_node = &psci_driver,
};

void psci_init(void)
{
    device_tree::register_driver(&psci_driver);
}

INIT_LEVEL_CORE_KERNEL_ENTRY(psci_init);
