/*
 * Copyright (c) 2021 - 2026 Pedro Falcato
 * This file is part of Onyx, and is released under the terms of the GPLv2 License
 * check LICENSE at the root directory for more information
 *
 * SPDX-License-Identifier: GPL-2.0-only
 */
#include "include/pci_bus.h"

#include <string.h>

#include <onyx/log.h>
#include <onyx/panic.h>

#include <pci/pci.h>

#include "include/pci_root.h"

#include <onyx/memory.hpp>

namespace pci
{

#define PCI_BRIDGE_BASE_EXTENDED 1
#define PCI_BRIDGE_BASE_BITS     0x3
bool pci_device::bridge_supports_32bit_io()
{
    return (read(PCI_REGISTER_IO_BASE, sizeof(u16)) & PCI_BRIDGE_BASE_BITS) ==
           PCI_BRIDGE_BASE_EXTENDED;
}

bool pci_device::bridge_has_pref_window()
{
    /* The prefetchable window is optional and hardwired to 0 if it's not there */
    if (read(PCI_REGISTER_PREF_MEMORY_BASE, sizeof(u32)) != 0)
        return true;

    write(0xffe0fff0, PCI_REGISTER_PREF_MEMORY_BASE, sizeof(u32));
    const bool implemented = read(PCI_REGISTER_PREF_MEMORY_BASE, sizeof(u32)) != 0;
    write(0, PCI_REGISTER_PREF_MEMORY_BASE, sizeof(u32));
    return implemented;
}

bool pci_device::bridge_supports_64bit_prefetch()
{
    if ((read(PCI_REGISTER_PREF_MEMORY_BASE, sizeof(u16)) & PCI_BRIDGE_BASE_BITS) !=
        PCI_BRIDGE_BASE_EXTENDED)
        return false;

    /* The bridge claims to support it, check if the upper bits can actually be written to */
    const u32 old = read(PCI_REGISTER_UPPER_PREF_BASE, sizeof(u32));
    write(0xffffffff, PCI_REGISTER_UPPER_PREF_BASE, sizeof(u32));
    const bool writable = read(PCI_REGISTER_UPPER_PREF_BASE, sizeof(u32)) != 0;
    write(old, PCI_REGISTER_UPPER_PREF_BASE, sizeof(u32));
    return writable;
}

int pci_device::bridge_set_io_window(u32 io_start, u32 io_end)
{
    /* IO base and IO limit. These need to be 4K aligned (bottom 12 bits are hardwired to
     * 0). The bottom bit specifies that the bridge supports the extended 32-bit IO port range. It
     * is also hardwired.
     */
    constexpr u32 bottom_bits_mask = (1u << 12) - 1;
    assert((io_start & bottom_bits_mask) == 0);
    assert((io_end & bottom_bits_mask) == 0);

    /* PCI works with base-limit (inclusive). */
    io_end--;
    u16 old = read(PCI_REGISTER_IO_BASE, sizeof(u16));
    bool supports_io32 = (old & PCI_BRIDGE_BASE_BITS) == PCI_BRIDGE_BASE_EXTENDED;

    /* Check if IO32 is supported before assigning */
    if (!supports_io32 && (io_start > UINT16_MAX || io_end > UINT16_MAX))
    {
        pr_err("pci: attempted to assign IO window [%x, %x] to a bridge that does not support "
               "32-bit IO\n",
               io_start, io_end);
        return -EIO;
    }

    /* Despite IO_BASE being able to express at least 16 bits worth of IO addressing, IO_BASE and
     * IO_LIMIT are 8-bit registers. In this case, register bits [7:4] map to address[15:12]. */

#define PCI_IO_BASE(x) ((((x) & 0xffff) >> 12) << 4)
    write(PCI_IO_BASE(io_start), PCI_REGISTER_IO_BASE, sizeof(u8));

    /* Check if this bridge implements the IO window, if not, -EIO */
    if ((read(PCI_REGISTER_IO_BASE, sizeof(u16)) & 0xf0) != PCI_IO_BASE(io_start))
    {
        pr_err("pci: attempted to assign IO window [%x, %x] to a bridge that does not support IO\n",
               io_start, io_end);
        return -EIO;
    }

    write(PCI_IO_BASE(io_end), PCI_REGISTER_IO_LIMIT, sizeof(u8));

    if (supports_io32)
    {
        write(io_start >> 16, PCI_REGISTER_UPPER_IO_BASE, sizeof(u16));
        write(io_end >> 16, PCI_REGISTER_UPPER_IO_LIMIT, sizeof(u16));
    }

    return 0;
}

int pci_device::bridge_set_mem_window(u32 start, u32 end)
{
    constexpr u32 bottom_bits_mask = (1u << 20) - 1;
    assert((start & bottom_bits_mask) == 0);
    assert((end & bottom_bits_mask) == 0);

    end--;
    write((start >> 16) & 0xffff, PCI_REGISTER_MEMORY_BASE, sizeof(u16));

    /* Check if this bridge implements the MMIO window, if not, -EIO */
    if ((read(PCI_REGISTER_MEMORY_BASE, sizeof(u16)) & 0xfff0) != ((start >> 16) & 0xfff0))
    {
        pr_err("pci: attempted to assign MMIO window [%x, %x] to a bridge that does not support "
               "MMIO\n",
               start, end);
        return -EIO;
    }

    write((end >> 16) & 0xffff, PCI_REGISTER_MEMORY_LIMIT, sizeof(u16));

    return 0;
}

int pci_device::bridge_set_pref_mem_window(u64 start, u64 end)
{
    constexpr u32 bottom_bits_mask = (1u << 20) - 1;
    assert((start & bottom_bits_mask) == 0);
    assert((end & bottom_bits_mask) == 0);
    u16 old = read(PCI_REGISTER_PREF_MEMORY_BASE, sizeof(u16));
    bool supports_pref64 = (old & PCI_BRIDGE_BASE_BITS) == PCI_BRIDGE_BASE_EXTENDED;

    end--;
    /* Check if pref64 is supported before assigning */
    if (!supports_pref64 && (start > UINT32_MAX || end > UINT32_MAX))
    {
        pr_err("pci: attempted to assign MMIO window [%lx, %lx] > 4GB to a "
               "bridge that does not support 64-bit mem\n",
               start, end);
        return -EIO;
    }
    write((start >> 16) & 0xffff, PCI_REGISTER_PREF_MEMORY_BASE, sizeof(u16));

    /* Check if this bridge implements the MMIO window, if not, -EIO */
    if ((read(PCI_REGISTER_PREF_MEMORY_BASE, sizeof(u16)) & 0xfff0) != ((start >> 16) & 0xfff0))
    {
        pr_err("pci: attempted to assign prefetchable MMIO window [%lx, %lx] to a bridge that does "
               "not support prefetchable mmio\n",
               start, end);
        return -EIO;
    }

    write((end >> 16) & 0xffff, PCI_REGISTER_PREF_MEMORY_LIM, sizeof(u16));

    if (supports_pref64)
    {
        write(start >> 32, PCI_REGISTER_UPPER_PREF_BASE, sizeof(u32));
        write(end >> 32, PCI_REGISTER_UPPER_PREF_LIM, sizeof(u32));
    }

    return 0;
}

/*
 * Broad commentary on the PCI resource assignment algorithm:
 *
 * The base unit of resource assignment is our pci_res_req. It represents a resource request,
 * including a way to map it back to the device or bridge itself. Every BAR is a resource request,
 * and every bridge window is a resource request. These are formed in a bottom-up fashion. Every
 * pci_res_req belongs to a pci_bus_resource (attached to a pci_bus). pci_bus::select_window()
 * selects a resource's placement in the multiple bus windows. After bus enumeration, these
 * requests are sorted by alignment in order to provide efficient window usage. Each bus window's
 * size is then calculated. Sizing and assignment need to take the same order, or success is not
 * guaranteed.
 *
 * Later, in assign_bus_resources(), resources are carved from bridge windows in a top-down fashion.
 * The allocation algorithm uses only the resource flags (DEV_RESOURCE_*) to control placement of
 * resources. Allocated bridge windows are converted into child bridge windows
 * (window_to_root_rsrc()) and recursed back onto assign_bus_resources().
 */

/**
 * @brief Add a resource to the to-be-allocated types
 *
 * @param req Resource request
 */
void pci_bus::add_res(const pci_res_req &req)
{
    pci_bus_resource &res = resources[select_window(req.flags)];

    if (!res.res_reqs.push_back(req))
        panic("oom adding PCI resource");
}

pci_resource_type pci_bus::select_window(u32 res_flags) const
{
    if (res_flags & DEV_RESOURCE_FLAG_IO_PORT)
        return PCI_RSRC_TYPE_IO;

    /* The root bus does not have a PCI-to-PCI bridge in front of it. Thus, it does not have the
     * concept of a "window" (aside from the root windows). Lets keep all of this memory together
     * (when sorting, etc). This is fine, as alloc_resource() picks the root window from the
     * resource flags. */
    if (is_root_bus())
        return PCI_RSRC_TYPE_MEM;

    /* Prefetchable memory can go in a non-prefetchable window, but not the other way around */
    if (!(res_flags & DEV_RESOURCE_FLAG_PREFETCHABLE) || !has_pref_window)
        return PCI_RSRC_TYPE_MEM;

    /* If the bridge has 64-bit PREF window support, and the given prefetchable resource isn't
     * 64-bit, prefer to place it in MEM (which is always 32-bit behind a bridge). We don't want to
     * artificially stop the PREF window from being 64-bit, especially if there are other large BARs
     * around. */
    if (pref_window_64bit && !(res_flags & DEV_RESOURCE_FLAG_MEM64))
        return PCI_RSRC_TYPE_MEM;

    return PCI_RSRC_TYPE_PREF;
}

u32 pci_bus::window_flags(pci_resource_type type) const
{
    switch (type)
    {
        case PCI_RSRC_TYPE_IO:
            return DEV_RESOURCE_FLAG_IO_PORT;
        case PCI_RSRC_TYPE_MEM:
            return DEV_RESOURCE_FLAG_MEM;
        case PCI_RSRC_TYPE_PREF:
            return DEV_RESOURCE_FLAG_MEM | DEV_RESOURCE_FLAG_PREFETCHABLE |
                   (pref_window_64bit ? DEV_RESOURCE_FLAG_MEM64 : 0);
        default:
            UNREACHABLE();
    }
}

template <typename RandomIt>
void sort(RandomIt first, RandomIt last)
{
    using Type = typename cul::remove_reference<decltype(*RandomIt{})>::type;
    auto compare = [](const void *lhs_, const void *rhs_, void *ctx) -> int {
        const Type &lhs = *(Type *) lhs_;
        const Type &rhs = *(Type *) rhs_;

        if (lhs < rhs)
            return -1;
        else if (lhs > rhs)
            return 1;
        else
            return 0;
    };

    qsort_r(first, last - first, sizeof(Type), compare, nullptr);
}

void pci_bus_resource::calculate_size()
{
    /* Bridge MEM windows are at least 1MB aligned, IO windows are at least 4KB aligned */
    const u64 required_alignment = type == PCI_RSRC_TYPE_IO ? 0x1000 : 0x100000;

    /* No resource? Just bail the whole logic */
    if (!res_reqs.size())
        return;

    /* Sort the whole request (by alignment). This will grant us a more ideal layout. */
    sort(res_reqs.begin(), res_reqs.end());
    this->required_alignment = cul::max(res_reqs.back().alignment, required_alignment);
    for (auto it = res_reqs.end() - 1; it >= res_reqs.begin(); it--)
    {
        const auto &req = *it;
        size = cul::align_up2(size, req.alignment);
        size += req.size;
    }
    size = cul::align_up2(size, required_alignment);
}

/**
 * @brief Calculate the required resources
 * to be assigned to the PCI-PCI bridge.
 *
 */
void pci_bus::calculate_needed_resources()
{
    for_every_device([this](device *dev_) -> bool {
        pci_device *dev = (pci_device *) dev_;
        dev->for_every_resource([this, dev](dev_resource *res) -> bool {
            /* If initialized, skip. */
            if (res->start() != 0)
                return true;

            /* Build a resource request and pass it onto add_res */
            pci_res_req req;
            req.dev = dev;
            req.res = res;
            req.child = nullptr;
            req.size = req.alignment = res->size();
            req.flags = res->flags();
            req.child_window = PCI_RSRC_TYPE_MAX;

            this->add_res(req);
            return true;
        });
        return true;
    });

    for (auto &resource : resources)
    {
        resource.calculate_size();
        printk("pci-bus %04x:%02x: needs window of alignment %lx size %lx\n",
               parent_root->get_segment(), nbus, resource.required_alignment, resource.size);
    }
}

/**
 * @brief Initialize the not-initialized bridge
 *
 */
void pci_device::init_bridge()
{
    auto parent_bus = get_pci_bus();
    /* We don't have a secondary bus, so allocate and set one */
    const u8 nbus = parent_bus->get_parent_root()->allocate_bus_nr();
    write(address.bus, PCI_REGISTER_PRIMARY_BUS, sizeof(u8));
    write(nbus, PCI_REGISTER_SECONDARY_BUS, sizeof(u8));
    write(0xff, PCI_REGISTER_SUBORDINATE_BUS, sizeof(u8));

    /* Disable all kinds of IO over the bridge, explicitly
       Note that these ranges are all disabled if limit is smaller
       than base.
    */

    bridge_set_io_window(0x2000, 0x1000);
    bridge_set_mem_window(0x200000, 0x100000);
    bridge_set_pref_mem_window(0x300000, 0x200000);
}

expected<pci_root_resource, int> pci_root::carve_resource(cul::vector<pci_root_resource> &windows,
                                                          u64 alignment, u64 size,
                                                          unsigned int flags)
{
    for (auto &region : windows)
    {
        if (region.flags != flags)
            continue;

        const u64 start = cul::align_up2(region.pci_start, alignment);
        const u64 misalign = start - region.pci_start;

        printk("pci: Trying to fit alignment %lx size %lx on [%lx, %lx]\n", alignment, size,
               region.pci_start, region.pci_start + region.size - 1);
        /* Check if we have enough size */
        if (region.size < size + misalign)
            continue;

        const u64 cpu_start = region.cpu_start + misalign;
        const u64 leftover = region.size - (size + misalign);
        const pci_root_resource first_half{region.pci_start, region.cpu_start, misalign,
                                           region.flags};

        assert((start & (alignment - 1)) == 0);

        region.pci_start = start + size;
        region.cpu_start = cpu_start + size;
        region.size = leftover;
        if (misalign)
        {
            // We have a first half to reinsert into the list
            if (!windows.push_back(first_half))
                return unexpected<int>{-ENOMEM};
        }

        printk("pci: assigning [%lx, %lx]\n", start, start + size - 1);

        return pci_root_resource{start, cpu_start, size, flags};
    }

    return unexpected<int>{-EIO};
}

static unsigned int window_to_root_rsrc(pci_resource_type type)
{
    switch (type)
    {
        case PCI_RSRC_TYPE_IO:
            return PCI_ROOT_RSRC_IO;
        case PCI_RSRC_TYPE_MEM:
            return PCI_ROOT_RSRC_MEM;
        case PCI_RSRC_TYPE_PREF:
            return PCI_ROOT_RSRC_MEM | PCI_ROOT_RSRC_PREF;
        default:
            UNREACHABLE();
    }
}

expected<pci_root_resource, int> pci_root::alloc_resource(pci_bus *bus,
                                                          cul::vector<pci_root_resource> &windows,
                                                          u64 alignment, u64 size, u32 res_flags)
{
    /* Bridge windows have precise sizes (and predicted layouts), so falling back to other types is
     * not possible (and these decisions were already taken previously). */
    if (!bus->is_root_bus())
        return carve_resource(windows, alignment, size,
                              window_to_root_rsrc(bus->select_window(res_flags)));

    static constexpr unsigned int pref_flags[] = {PCI_ROOT_RSRC_PREF, 0};
    static constexpr unsigned int mem_flags[] = {PCI_ROOT_RSRC_MEM64, PCI_ROOT_RSRC_MEM};

    if (res_flags & DEV_RESOURCE_FLAG_IO_PORT)
        return carve_resource(windows, alignment, size, PCI_ROOT_RSRC_IO);

    /* Host bridges (and devices under them) support (and can use) any kind of window (including
     * MEM64 !PREF, which isn't possible under a PCI-to-PCI bridge). They are also not constrained
     * by any bridge window. Thus, we try to allocate from multiple ROOT_RSRC types. PREF resources
     * will strongly prefer PREF windows, and 64-bit resources will prefer MEM64 windows. PREF can
     * fallback to MEM, and MEM64 can fallback to MEM. */
    for (auto pref : pref_flags)
    {
        if (pref && !(res_flags & DEV_RESOURCE_FLAG_PREFETCHABLE))
            continue;

        for (auto mem : mem_flags)
        {
            if (mem == PCI_ROOT_RSRC_MEM64 && !(res_flags & DEV_RESOURCE_FLAG_MEM64))
                continue;

            auto ex = carve_resource(windows, alignment, size, mem | pref);
            if (ex.has_value() || ex.error() != -EIO)
                return ex;
        }
    }

    return unexpected<int>{-EIO};
}

struct pci_child_window
{
    pci_bus *bus;
    pci_root_resource window;
};

void pci_root::assign_bus_resources(pci_bus *parent_bus, cul::vector<pci_root_resource> &windows)
{
    int st = 0;
    cul::vector<pci_child_window> child_windows;

    if (st != 0)
        panic("pci: Failed to assign PCI resources: %d\n", st);

    for (auto &bus_resource : parent_bus->resources)
    {
        auto &requests = bus_resource.res_reqs;
        if (bus_resource.size == 0)
            continue;

        /* Algorithm: Go through the ranges in descending size and attempt to allocate. If needed to
         * split, split.
         */
        for (auto it = requests.end() - 1; it >= requests.begin(); it--)
        {
            const auto &req = *it;
            auto ex = alloc_resource(parent_bus, windows, req.alignment, req.size, req.flags);
            auto res = ex.unwrap();
            const auto dev = req.dev;

            if (req.res)
            {
                DCHECK(req.child_window == PCI_RSRC_TYPE_MAX);
                auto resource = req.res;
                // Device resource, assign
                dev->assign_bar(resource->bus_index(), res.pci_start);
                resource->set_limits(res.cpu_start, res.cpu_start + res.size - 1);
            }
            else
            {
                if (req.child_window == PCI_RSRC_TYPE_PREF)
                    dev->bridge_set_pref_mem_window(res.pci_start, res.pci_start + res.size);
                else if (req.child_window == PCI_RSRC_TYPE_MEM)
                    dev->bridge_set_mem_window(static_cast<u32>(res.pci_start),
                                               static_cast<u32>(res.pci_start + res.size));
                else
                    dev->bridge_set_io_window(static_cast<u32>(res.pci_start),
                                              static_cast<u32>(res.pci_start + res.size));

                /* Convert the child window into root resource flags. */
                res.flags = window_to_root_rsrc(req.child_window);
                if (!child_windows.push_back(pci_child_window{req.child, res}))
                    panic("pci: Out of memory assigning PCI resources");
            }
        }
    }

    // Everything has an address now, so devices can start decoding them
    parent_bus->for_every_device([](device *dev) -> bool {
        ((pci_device *) dev)->enable_device();
        return true;
    });

    // Child buses allocate out of the windows we just assigned to their bridge
    parent_bus->for_every_child_bus_unlocked([&](::bus *b) -> bool {
        auto child = (pci_bus *) b;
        cul::vector<pci_root_resource> bus_windows;

        for (const auto &w : child_windows)
        {
            if (w.bus == child && !bus_windows.push_back(w.window))
                panic("pci: Out of memory assigning PCI resources");
        }

        assign_bus_resources(child, bus_windows);
        return true;
    });
}

/**
 * @brief Assign resources to devices and bridges
 *
 */
void pci_root::assign_resources()
{
    assign_bus_resources(this, host_bridge_rsrc);
    bind_drivers();
}

/**
 * @brief Finish the bridge initialization
 *
 */
void pci_device::finish_bridge_init()
{
    write(get_pci_bus()->get_parent_root()->last_bus_nr(), PCI_REGISTER_SUBORDINATE_BUS,
          sizeof(u8));
}

pci_device *pci_bus::enumerate_device(const device_address &addr, pcie_allocation *alloc)
{
    // printk("Device at %04x:%02x:%02x.%02x\n", addr.segment, addr.bus, addr.device,
    // addr.function);

    /* Set up the pci device's name */
    char name_buf[50] = {};
    snprintf(name_buf, 50, "%04x:%02x:%02x.%02x", addr.segment, addr.bus, addr.device,
             addr.function);

    auto vendor = (uint16_t) read_config(addr, PCI_REGISTER_VENDOR_ID, sizeof(uint16_t));
    auto device_id = (uint16_t) read_config(addr, PCI_REGISTER_DEVICE_ID, sizeof(uint16_t));
    auto dev = make_unique<pci_device>(strdup(name_buf), this, nullptr, device_id, vendor, addr);
    if (!dev)
        panic("Out of memory allocating pci device");

    dev->set_alloc(alloc);

    /* If the root bus has a device tree node, it's possible we do too. Lets sniff that out. */
    if (parent_root->get_dt_node())
        enumerate_dt_device(dev.get());

    dev->init();
    auto raw_dev = dev.get();

    bus_add_device(this, dev.release());

    if ((raw_dev->header_type() & PCI_TYPE_MASK) == PCI_TYPE_BRIDGE)
    {
        auto nbus = (uint8_t) raw_dev->read(PCI_REGISTER_SECONDARY_BUS, sizeof(uint8_t));
        bool finish_bridge_init = false;

        if (nbus == 0)
        {
            // If the secondary bus is 0, this bridge is uninitialized, so do it.
            // Then, re-read nbus
            raw_dev->init_bridge();
            nbus = (uint8_t) raw_dev->read(PCI_REGISTER_SECONDARY_BUS, sizeof(uint8_t));
            finish_bridge_init = true;
        }

        // printk("PCI-to-PCI bridge at nbus %x!\n", nbus);
        auto bus = new pci_bus{nbus, this, this->parent_root};
        if (!bus)
            panic("Out of memory allocating pci bus");

        bus->set_dt_node(raw_dev->get_dt_node());
        bus->set_bridge(raw_dev);
        bus->set_pref_window(raw_dev->bridge_has_pref_window(),
                             raw_dev->bridge_supports_64bit_prefetch());
        bus->discover();

        if (finish_bridge_init)
            raw_dev->finish_bridge_init();

        // Sum this bridge's resources with our own.
        // We need to do this since this bridge's resources count like a device and need
        // to be under our own. Our bridge may not have the same kinds of windows, so they don't
        // necessarily go in the same one.
        for (const auto &res : bus->resources)
        {
            if (res.size == 0)
                continue;
            pci_res_req req;
            req.dev = raw_dev;
            req.res = nullptr;
            req.child = bus;
            req.size = res.size;
            req.alignment = res.required_alignment;
            /* Convert the child bus (bridge) window type into proper resource flags. These will
             * control the placement of the window itself.*/
            req.flags = bus->window_flags(res.type);
            req.child_window = res.type;
            add_res(req);
        }

        // The pci_bus constructor already added it to our child buses
        pci::add_bus(bus);
    }

    return raw_dev;
}

void pci_bus::discover()
{
    device_address addr;
    addr.segment = parent_root->get_segment();
    addr.bus = nbus;
    addr.function = 0;
    addr.device = 0;
    auto alloc = get_alloc();

    for (unsigned int dev = 0; dev < PCI_NR_DEV; dev++)
    {
        addr.device = dev;
        addr.function = 0;
        // Probe it by reading the vendor ID - if there's no device present
        // there will be an abort generated by the PCI controller and we get an
        // all-ones value

        uint16_t vendor_id = (uint16_t) read_config(addr, PCI_REGISTER_VENDOR_ID, sizeof(uint16_t));

        if (vendor_id == 0xffff)
            continue;

        auto device = enumerate_device(addr, alloc);

        auto a = addr;

        auto header = (uint16_t) device->read(PCI_REGISTER_HEADER, sizeof(uint16_t));

        if (header & PCI_HEADER_MULTIFUNCTION)
        {
            for (int i = 1; i < 8; i++)
            {
                a.function = i;

                if ((uint16_t) read_config(a, PCI_REGISTER_VENDOR_ID, sizeof(uint16_t)) == 0xffff)
                    continue;

                enumerate_device(a, alloc);
            }
        }
    }

    calculate_needed_resources();
}

#ifdef CONFIG_ACPI

acpi_status pci_bus::route_bus_irqs(acpi_handle bus_object)
{
    acpi_buffer buf;
    buf.length = ACPI_ALLOCATE_BUFFER;

    // The gist of this is that we need to get an irq routing table for the root complex, and
    // not so much for the other buses, which may or may not have _PRT methods.
    if (auto st = acpi_get_irq_routing_table(bus_object, &buf); ACPI_FAILURE(st))
    {
        return st;
    }

    // This is all documented in ACPI spec 6.13 _PRT

    acpi_pci_routing_table *it = (acpi_pci_routing_table *) buf.pointer;
    for (; it->length != 0; it = (acpi_pci_routing_table *) ACPI_NEXT_RESOURCE(it))
    {
        // The format for Address is the same as in _ADR
        // Bits [0...16] -> Function
        // Bits [16...32] -> Device
        // It's also specified in 6.13 that Address' function field MUST be 0xffff,
        // which means all functions under $device, so we can safely ignore it and filter
        // for functions with address {$segment, $bus, $device, any}
        uint8_t devnum = it->address >> 16;

        uint32_t pin = it->pin;
        uint32_t gsi = -1;
        bool level = true;
        bool active_high = false;

        // If the first byte of the source is 0, the GSI is SourceIndex
        if (it->source[0] == 0)
        {
            gsi = it->source_index;
        }
        else
        {
            // Else, Source contains the Path of the object we need to evaluate
            // with _CRS in order to get IRQ configuration for the pin.
            acpi_handle link_obj;
            acpi_status st = acpi_get_handle(bus_object, it->source, &link_obj);

            if (ACPI_FAILURE(st))
            {
                ERROR("acpi", "Error while calling AcpiGetHandle: %x\n", st);
                return st;
            }

            acpi_buffer rbuf;
            rbuf.length = ACPI_ALLOCATE_BUFFER;
            rbuf.pointer = nullptr;

            st = acpi_get_current_resources(link_obj, &rbuf);
            if (ACPI_FAILURE(st))
            {
                ERROR("acpi", "Error while calling AcpiGetCurrentResources: %x\n", st);
                return st;
            }

            for (acpi_resource *res = (acpi_resource *) rbuf.pointer;
                 res->type != ACPI_RESOURCE_TYPE_END_TAG; res = ACPI_NEXT_RESOURCE(res))
            {
                if (res->type == ACPI_RESOURCE_TYPE_IRQ)
                {
                    level = res->data.irq.triggering == ACPI_LEVEL_SENSITIVE;
                    active_high = res->data.irq.polarity == ACPI_ACTIVE_HIGH;
                    gsi = res->data.irq.interrupts[it->source_index];
                    break;
                }
                else if (res->type == ACPI_RESOURCE_TYPE_EXTENDED_IRQ)
                {
                    level = res->data.extended_irq.triggering == ACPI_LEVEL_SENSITIVE;
                    active_high = res->data.extended_irq.polarity == ACPI_ACTIVE_HIGH;
                    gsi = res->data.extended_irq.interrupts[it->source_index];
                    break;
                }
            }

            free(rbuf.pointer);
        }

        // Find every device that matches the address mentioned above, and set
        // the pin_to_gsi information.
        // TODO: This is weird and can be done without keeping information in
        // pci_device
        for_every_device([&](device *dev_) -> bool {
            auto dev = (pci_device *) dev_;

            // Skip this device if it's not our device
            if (dev->addr().device != devnum)
                return true;

            auto pin_to_gsi = dev->get_pin_to_gsi();

            pin_to_gsi[pin].active_high = active_high;
            pin_to_gsi[pin].gsi = gsi;
            pin_to_gsi[pin].level = level;

            auto addr = dev->addr();

            printf("acpi: %04x:%02x:%02x.%02x: pin INT%c ==> GSI %u\n", addr.segment, addr.bus,
                   addr.device, addr.function, 'A' + pin, gsi);

            return true;
        });
    }

    return AE_OK;
}
#endif

/**
 * @brief Allocate a bus number for a PCI-PCI bridge
 *
 * @return Bus number
 */
u8 pci_root::allocate_bus_nr()
{
    pr_info("pci: allocating bus %u\n", next_bus_allocation_);
    return next_bus_allocation_++;
}

/**
 * @brief Retrieve the last bus number assigned
 *
 * @return Last bus number assigned
 */
u8 pci_root::last_bus_nr() const
{
    return next_bus_allocation_ - 1;
}

/**
 * @brief Add a resource to this root's host bridge
 *
 * @param resource PCI resource to add
 * @return 0 on success, negative error codes
 */
int pci_root::add_resource(pci_root_resource &&resource)
{
    if (!host_bridge_rsrc.push_back(cul::move(resource)))
        return -ENOMEM;
    return 0;
}

} // namespace pci
