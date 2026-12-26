/*
 * Copyright (c) 2026 Pedro Falcato
 * This file is part of Onyx, and is released under the terms of the GPLv2 License
 * check LICENSE at the root directory for more information
 *
 * SPDX-License-Identifier: GPL-2.0-only
 */
#ifndef _HOST_FAKE_PCI_H
#define _HOST_FAKE_PCI_H

#include <onyx/types.h>

#include <pci/pci.h>

#include "../../../drivers/pci/include/config_accessor.h"
#include "../../../drivers/pci/include/pci_root.h"

/* BAR types, as they show up in the hardwired bottom bits */
#define FAKE_BAR_MEM32 0x0
#define FAKE_BAR_IO    0x1
#define FAKE_BAR_MEM64 0x4
#define FAKE_BAR_PREF  0x8

/* An address range, both ends inclusive. Like in hardware, base > limit means it's disabled. */
struct fake_range
{
    u64 base;
    u64 limit;

    bool enabled() const
    {
        return base <= limit;
    }

    bool contains(const fake_range &r) const
    {
        return enabled() && r.enabled() && r.base >= base && r.limit <= limit;
    }

    bool overlaps(const fake_range &r) const
    {
        return enabled() && r.enabled() && r.base <= limit && base <= r.limit;
    }
};

/**
 * @brief A PCI function's config space
 * Each bit is either writable or hardwired, which is what BAR sizing and bridge probing depend on.
 */
class fake_pci_function
{
protected:
    u8 config[PCI_CONFIGURATION_SPACE_SIZE];
    u8 writable[PCI_CONFIGURATION_SPACE_SIZE];
    u64 bar_size[PCI_NR_BARS];

    /* Set a register's value, and which of its bits can be written to by the kernel */
    void set_reg(u16 off, size_t size, u64 val, u64 writable_mask);

public:
    fake_pci_function(u16 vendor, u16 device);
    virtual ~fake_pci_function() = default;

    /**
     * @brief Implement a BAR
     *
     * @param index Index of the BAR. 64-bit BARs also take up index + 1
     * @param size Size, needs to be a power of 2
     * @param type FAKE_BAR_*
     */
    void add_bar(unsigned int index, u64 size, u32 type);

    /* Get the address range the BAR is currently decoding */
    fake_range bar(unsigned int index) const;

    u64 read(u16 off, size_t size) const;
    void write(u64 val, u16 off, size_t size);

    bool is_bridge() const;

    /* Tell the kernel that there may be something in this device's other functions */
    void set_multifunction();
};

struct fake_pci_bus
{
    fake_pci_function *functions[PCI_NR_DEV][8];

    constexpr fake_pci_bus() : functions{}
    {
    }

    ~fake_pci_bus()
    {
        for (int i = 0; i < PCI_NR_DEV; i++)
        {
            for (int j = 0; j < 8; j++)
            {
                if (functions[i][j])
                    delete functions[i][j];
            }
        }
    }

    CLASS_DISALLOW_COPY(fake_pci_bus);
    fake_pci_bus(fake_pci_bus &&bus)
    {
        if (&bus == this)
            return;
        for (int i = 0; i < PCI_NR_DEV; i++)
        {
            for (int j = 0; j < 8; j++)
            {
                functions[i][j] = bus.functions[i][j];
                bus.functions[i][j] = nullptr;
            }
        }
    }

    fake_pci_bus &operator=(fake_pci_bus &&bus)
    {
        if (&bus == this)
            return *this;
        for (int i = 0; i < PCI_NR_DEV; i++)
        {
            for (int j = 0; j < 8; j++)
            {
                functions[i][j] = bus.functions[i][j];
                bus.functions[i][j] = nullptr;
            }
        }
        return *this;
    }

    void add(fake_pci_function *func, unsigned int device, unsigned int function = 0)
    {
        functions[device][function] = func;

        bool multifunction = false;
        for (int i = 1; i < 8; i++)
            multifunction |= functions[device][i] != nullptr;

        for (auto f : functions[device])
        {
            if (f && multifunction)
                f->set_multifunction();
        }
    }

    fake_pci_function &at(u16 dev, u16 function)
    {
        auto func = functions[dev][function];
        if (!func)
            panic("broken test?");
        return *func;
    }
};

/* A PCI-PCI bridge. Bus numbers and windows start out unconfigured. */
class fake_pci_bridge : public fake_pci_function
{
public:
    fake_pci_bus secondary;

    fake_pci_bridge(fake_pci_bus &&bus);

    fake_range io_window() const;
    fake_range mem_window() const;
    fake_range pref_window() const;
};

/**
 * @brief A host bridge, which intercepts every config space access while it's alive
 * Accesses are routed through the bridges' bus numbers, and get all-ones if there's no one there.
 */
class fake_pci_host : public pci::config_accessor
{
public:
    fake_pci_bus bus;
    pci::pci_root *root;

    fake_pci_host();
    ~fake_pci_host();

    fake_pci_function *find_function(const pci::device_address &addr);
    /* flags is PCI_ROOT_RSRC_* */
    void add_window(u64 pci_start, u64 cpu_start, u64 size, unsigned int flags);

    /* Enumerate the buses and assign resources, like a real host bridge driver */
    void probe();

    uint64_t read(const pci::device_address &addr, uint16_t off, size_t size,
                  const pcie_allocation *alloc = nullptr) override;
    void write(const pci::device_address &addr, uint64_t value, uint16_t off, size_t size,
               const pcie_allocation *alloc = nullptr) override;
};

#endif
