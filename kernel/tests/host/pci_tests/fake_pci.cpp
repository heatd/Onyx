/*
 * Copyright (c) 2026 Pedro Falcato
 * This file is part of Onyx, and is released under the terms of the GPLv2 License
 * check LICENSE at the root directory for more information
 *
 * SPDX-License-Identifier: GPL-2.0-only
 */
#include "fake_pci.h"

#include <assert.h>
#include <string.h>

#include <host/bridge.h>

fake_pci_function::fake_pci_function(u16 vendor, u16 device) : config{}, writable{}, bar_size{}
{
    set_reg(PCI_REGISTER_VENDOR_ID, sizeof(u16), vendor, 0);
    set_reg(PCI_REGISTER_DEVICE_ID, sizeof(u16), device, 0);
    set_reg(PCI_REGISTER_COMMAND, sizeof(u16), 0,
            PCI_COMMAND_IOSPACE | PCI_COMMAND_MEMORY_SPACE | PCI_COMMAND_BUS_MASTER |
                PCI_COMMAND_INTR_DISABLE);
}

void fake_pci_function::set_reg(u16 off, size_t size, u64 val, u64 writable_mask)
{
    assert(off + size <= PCI_CONFIGURATION_SPACE_SIZE);
    memcpy(&config[off], &val, size);
    memcpy(&writable[off], &writable_mask, size);
}

void fake_pci_function::add_bar(unsigned int index, u64 size, u32 type)
{
    const u32 type_bits = type & FAKE_BAR_IO ? 0x3 : 0xf;
    const u64 mask = ~(size - 1);

    assert(size > type_bits && (size & (size - 1)) == 0);
    assert(index < (is_bridge() ? 2 : PCI_NR_BARS));
    set_reg(PCI_BARx(index), sizeof(u32), type, mask & ~type_bits);
    if (type & FAKE_BAR_MEM64)
    {
        assert(index + 1 < (is_bridge() ? 2 : PCI_NR_BARS));
        set_reg(PCI_BARx(index) + 4, sizeof(u32), 0, mask >> 32);
    }

    bar_size[index] = size;
}

fake_range fake_pci_function::bar(unsigned int index) const
{
    assert(index < PCI_NR_BARS && bar_size[index] != 0);
    u64 val = read(PCI_BARx(index), sizeof(u32));

    if (val & FAKE_BAR_IO)
        val &= ~0x3ul;
    else
    {
        if (val & FAKE_BAR_MEM64)
            val |= read(PCI_BARx(index) + 4, sizeof(u32)) << 32;
        val &= ~0xful;
    }

    return {val, val + bar_size[index] - 1};
}

u64 fake_pci_function::read(u16 off, size_t size) const
{
    u64 val = 0;
    memcpy(&val, &config[off], size);
    return val;
}

void fake_pci_function::write(u64 val, u16 off, size_t size)
{
    for (size_t i = 0; i < size; i++, val >>= 8)
        config[off + i] = (config[off + i] & ~writable[off + i]) | (val & writable[off + i]);
}

bool fake_pci_function::is_bridge() const
{
    return (config[PCI_REGISTER_HEADER] & PCI_TYPE_MASK) == PCI_TYPE_BRIDGE;
}

void fake_pci_function::set_multifunction()
{
    set_reg(PCI_REGISTER_HEADER, sizeof(u8), config[PCI_REGISTER_HEADER] | PCI_HEADER_MULTIFUNCTION,
            0);
}

/* 1b36:0001 is QEMU's pci-bridge */
fake_pci_bridge::fake_pci_bridge(fake_pci_bus &&bus)
    : fake_pci_function{0x1b36, 0x0001}, secondary{cul::move(bus)}
{
    set_reg(PCI_REGISTER_HEADER, sizeof(u8), PCI_TYPE_BRIDGE, 0);
    set_reg(PCI_REGISTER_SUBCLASS, sizeof(u8), 0x04, 0);
    set_reg(PCI_REGISTER_CLASS, sizeof(u8), CLASS_BRIDGE_DEVICE, 0);

    set_reg(PCI_REGISTER_PRIMARY_BUS, sizeof(u8), 0, 0xff);
    set_reg(PCI_REGISTER_SECONDARY_BUS, sizeof(u8), 0, 0xff);
    set_reg(PCI_REGISTER_SUBORDINATE_BUS, sizeof(u8), 0, 0xff);

    /* The hardwired 1s mean 32-bit IO and 64-bit prefetchable memory are supported */
    set_reg(PCI_REGISTER_IO_BASE, sizeof(u8), 0x1, 0xf0);
    set_reg(PCI_REGISTER_IO_LIMIT, sizeof(u8), 0x1, 0xf0);
    set_reg(PCI_REGISTER_UPPER_IO_BASE, sizeof(u16), 0, 0xffff);
    set_reg(PCI_REGISTER_UPPER_IO_LIMIT, sizeof(u16), 0, 0xffff);
    set_reg(PCI_REGISTER_MEMORY_BASE, sizeof(u16), 0, 0xfff0);
    set_reg(PCI_REGISTER_MEMORY_LIMIT, sizeof(u16), 0, 0xfff0);
    set_reg(PCI_REGISTER_PREF_MEMORY_BASE, sizeof(u16), 0x1, 0xfff0);
    set_reg(PCI_REGISTER_PREF_MEMORY_LIM, sizeof(u16), 0x1, 0xfff0);
    set_reg(PCI_REGISTER_UPPER_PREF_BASE, sizeof(u32), 0, 0xffffffff);
    set_reg(PCI_REGISTER_UPPER_PREF_LIM, sizeof(u32), 0, 0xffffffff);
}

fake_range fake_pci_bridge::io_window() const
{
    const u64 base = (read(PCI_REGISTER_IO_BASE, sizeof(u8)) & 0xf0) << 8;
    const u64 limit = (read(PCI_REGISTER_IO_LIMIT, sizeof(u8)) & 0xf0) << 8;

    return {base | read(PCI_REGISTER_UPPER_IO_BASE, sizeof(u16)) << 16,
            limit | read(PCI_REGISTER_UPPER_IO_LIMIT, sizeof(u16)) << 16 | 0xfff};
}

fake_range fake_pci_bridge::mem_window() const
{
    return {(read(PCI_REGISTER_MEMORY_BASE, sizeof(u16)) & 0xfff0) << 16,
            (read(PCI_REGISTER_MEMORY_LIMIT, sizeof(u16)) & 0xfff0) << 16 | 0xfffff};
}

fake_range fake_pci_bridge::pref_window() const
{
    const u64 base = (read(PCI_REGISTER_PREF_MEMORY_BASE, sizeof(u16)) & 0xfff0) << 16;
    const u64 limit = (read(PCI_REGISTER_PREF_MEMORY_LIM, sizeof(u16)) & 0xfff0) << 16;

    return {base | read(PCI_REGISTER_UPPER_PREF_BASE, sizeof(u32)) << 32,
            limit | read(PCI_REGISTER_UPPER_PREF_LIM, sizeof(u32)) << 32 | 0xfffff};
}

/* Find the bus numbered nbus, starting from bus (which is numbered bus_nr) */
static fake_pci_bus *find_bus(fake_pci_bus *bus, u8 bus_nr, u8 nbus)
{
    if (bus_nr == nbus)
        return bus;

    for (auto &device : bus->functions)
    {
        for (auto func : device)
        {
            if (!func || !func->is_bridge())
                continue;

            const u8 secondary = func->read(PCI_REGISTER_SECONDARY_BUS, sizeof(u8));
            const u8 subordinate = func->read(PCI_REGISTER_SUBORDINATE_BUS, sizeof(u8));

            /* secondary = 0 is an unconfigured bridge, it doesn't forward anything */
            if (secondary != 0 && nbus >= secondary && nbus <= subordinate)
                return find_bus(&static_cast<fake_pci_bridge *>(func)->secondary, secondary, nbus);
        }
    }

    return nullptr;
}

fake_pci_host::fake_pci_host()
{
    pci::set_accessor(this);
    root = new pci::pci_root{0, 0};
    pci::add_bus(root);
}

fake_pci_host::~fake_pci_host()
{
    pci::set_accessor(nullptr);
}

void fake_pci_host::add_window(u64 pci_start, u64 cpu_start, u64 size, unsigned int flags)
{
    assert(root->add_resource(pci::pci_root_resource{pci_start, cpu_start, size, flags}) == 0);
}

void fake_pci_host::probe()
{
    root->discover();
    root->assign_resources();
}

fake_pci_function *fake_pci_host::find_function(const pci::device_address &addr)
{
    fake_pci_bus *b = addr.segment == 0 ? find_bus(&bus, 0, addr.bus) : nullptr;

    return b ? b->functions[addr.device][addr.function] : nullptr;
}

static bool access_is_valid(const pci::device_address &addr, u16 off, size_t size)
{
    if ((size == 1 || size == 2 || size == 4) && off + size <= PCI_CONFIGURATION_SPACE_SIZE)
        return true;

    host_test_fail(__FILE__, __LINE__, "bad config access to %02x:%02x.%x: offset %x size %zu",
                   addr.bus, addr.device, addr.function, off, size);
    return false;
}

uint64_t fake_pci_host::read(const pci::device_address &addr, uint16_t off, size_t size,
                             const pcie_allocation *alloc)
{
    if (!access_is_valid(addr, off, size))
        return -1ul;

    auto func = find_function(addr);
    return func ? func->read(off, size) : -1ul >> (64 - size * 8);
}

void fake_pci_host::write(const pci::device_address &addr, uint64_t value, uint16_t off,
                          size_t size, const pcie_allocation *alloc)
{
    if (!access_is_valid(addr, off, size))
        return;

    if (auto func = find_function(addr))
        func->write(value, off, size);
}
