/*
 * Copyright (c) 2023 - 2026 Pedro Falcato
 * This file is part of Onyx, and is released under the terms of the GPLv2 License
 * check LICENSE at the root directory for more information
 *
 * SPDX-License-Identifier: GPL-2.0-only
 */

#include <onyx/device_tree.h>
#include <onyx/platform.h>

#include "include/pci_bus.h"
#include "include/pci_root.h"

#ifdef CONFIG_DEVICE_TREE

static const char *pci_root_dt_ids[] = {"pci-host-ecam-generic", nullptr};

namespace pci
{

void pci_bus::find_dt_device(pci_device *dev)
{
    device_tree::node *node = dt_node;

    if (!node)
        return;
    const auto &addr = dev->address;

    /* For every child, snoop its reg and see if it matches our device number. */
    for (auto child : node->children)
    {
        int len;
        auto reg = (const fdt32_t *) child->get_property("reg", &len);
        if (!reg || len < 5 * (int) sizeof(fdt32_t))
            continue;
        /* Note that we only match device and function numbers. FW may number the buses differently,
         * so it's completely ignoreable. */
        if (((fdt32_to_cpu(reg[0]) >> 8) & 0xff) == (u32) (addr.device << 3 | addr.function))
        {
            dev->set_dt_node(child);
            return;
        }
    }
}

static u32 intc_cells(device_tree::node *intc, const char *name)
{
    u32 cells;
    /* When irq chips leave things like #address-cells out, that means 0. */
    return intc->get_property(name, &cells) == 0 ? cells : 0;
}

/**
 * @brief Look up a pin in an interrupt-map
 *
 * @param node Node with the interrupt-map
 * @param addr Address of the device, on the bus directly below node
 * @param pin Pin
 * @param irqd PCI irq metadata
 * @return IRQ number, or negative error codes
 */
static int map_intx(device_tree::node *node, const device_address &addr, u8 pin,
                    struct pci_irq *irqd)
{
    struct irq_desc desc;
    int err;

    /* PCI has 3 address cells and 1 interrupt cell */
    const u32 key[4] = {(u32) addr.bus << 16 | addr.device << 11 | addr.function << 8, 0, 0, pin};
    int map_len, mask_len;

    auto map = (const fdt32_t *) node->get_property("interrupt-map", &map_len);
    auto mask = (const fdt32_t *) node->get_property("interrupt-map-mask", &mask_len);
    if (!map || (mask && mask_len != (int) sizeof(key)))
        return -EINVAL;

    const fdt32_t *end = map + map_len / sizeof(fdt32_t);

    /* Each row is: address (3), pin (1), phandle (1), controller address, controller interrupt */
    while (end - map >= 5)
    {
        bool match = true;
        for (int i = 0; i < 4; i++)
        {
            const u32 m = mask ? fdt32_to_cpu(mask[i]) : 0xffffffff;
            if ((fdt32_to_cpu(map[i]) ^ key[i]) & m)
                match = false;
        }

        auto intc = device_tree::map_phandle(fdt32_to_cpu(map[4]));
        if (!intc)
            return -EINVAL;

        /* The size of the rest of the row depends on the controller, so we need this even if the
         * row doesn't match. */
        const u32 addr_cells = intc_cells(intc, "#address-cells");
        const u32 irq_cells = intc_cells(intc, "#interrupt-cells");
        map += 5;
        if (!irq_cells || (u64) (end - map) < (u64) addr_cells + irq_cells)
            return -EINVAL;

        const fdt32_t *irq = map + addr_cells;
        map = irq + irq_cells;

        if (!match)
            continue;

        err = platform_parse_dt_int(irq, irq_cells, &desc);
        if (err)
        {
            pr_warn("failed to parse device tree interrupt: %d\n", err);
            return err;
        }

        irqd->gsi = desc.gsi;
        irqd->active_high = desc.active_high;
        irqd->level = desc.level;
        return desc.gsi;
    }

    return -ENOENT;
}

void pci_bus::enumerate_dt_device(pci_device *dev)
{
    pci_bus *bus = dev->get_pci_bus();
    pci_device *walk = dev;
    int len;

    find_dt_device(dev);
    const u8 dev_pin = dev->read(PCI_REGISTER_INTN, sizeof(uint16_t)) >> 8;
    u8 pin = dev_pin;

    if (pin < 1 || pin > 4)
        return;

    /* We can't handle devices that describe their own interrupts yet. */
    if (auto node = dev->get_dt_node(); node)
    {
        if (node->get_property("interrupts", &len) ||
            node->get_property("interrupts-extended", &len))
        {
            dev_warn(dev, "pci-dt: interrupts property not supported\n");
            return;
        }
    }

    /* While we can't find a root bus (or bridge) with a proper interrupt-map, keep going upwards
     * and swizzle the pin. */
    while (bus)
    {
        device_tree::node *node = bus->get_dt_node();

        if (node && node->get_property("interrupt-map", &len))
            break;

        pin = ((pin - 1 + walk->address.device) % 4) + 1;
        walk = bus->parent_bridge;
        bus = bus->parent;
    }

    if (WARN_ON(!bus))
    {
        dev_err(dev, "pci-dt: nothing has an interrupt map??\n");
        return;
    }

    const int irq = map_intx(bus->get_dt_node(), walk->address, pin, &dev->pin_to_gsi[dev_pin - 1]);
    if (irq < 0)
    {
        dev_err(dev, "pci-dt: failed to map INT%c: %d\n", 'A' + dev_pin - 1, irq);
        return;
    }

    dev_info(dev, "pci-dt: INT%c is IRQ %d\n", 'A' + dev_pin - 1, irq);
}

#define PCI_DATA_SPACE_CODE_SHIFT 24
#define PCI_DATA_SPACE_CODE_MASK  (0x3)
#define PCI_DATA_IO_RANGE         (1U << 0)
#define PCI_DATA_MEM32            (1U << 1)
#define PCI_DATA_MEM64            (0x3)
#define PCI_DATA_PREFETCHABLE     (1U << 30)

int enumerate_root_bus_resources(pci_root *root, device_tree::node *dev)
{
    int length;
    const u32 *ranges = (const u32 *) dev->get_property("ranges", &length);
    if (!ranges)
    {
        pr_err("pci-dt: device has no ranges property\n");
        return -EIO;
    }

    const u32 *end = ranges + length / 4;

    // printk("addr cells %d\n", dev->address_cells);

    u32 data;
    u64 pci_address;
    u64 cpu_address;
    u64 size;

    // XXX not done properly
    while (ranges < end)
    {
        data = fdt32_to_cpu(*ranges);
        ranges++;
        memcpy(&pci_address, ranges, sizeof(u64));
        pci_address = fdt64_to_cpu(pci_address);
        ranges += 2;
        memcpy(&cpu_address, ranges, sizeof(u64));
        cpu_address = fdt64_to_cpu(cpu_address);
        ranges += 2;
        memcpy(&size, ranges, sizeof(u64));
        size = fdt64_to_cpu(size);
        ranges += 2;

        auto type = (data >> PCI_DATA_SPACE_CODE_SHIFT) & PCI_DATA_SPACE_CODE_MASK;
        const char *str = "unknown";
        unsigned int flags = 0;

        switch (type)
        {
            case PCI_DATA_IO_RANGE:
                str = "io";
                flags = PCI_ROOT_RSRC_IO;
                break;
            case PCI_DATA_MEM32:
                str = "mem";
                flags = PCI_ROOT_RSRC_MEM;
                break;
            case PCI_DATA_MEM64:
                str = "mem64";
                flags = PCI_ROOT_RSRC_MEM64;
                break;
        }

        if ((flags & (PCI_ROOT_RSRC_MEM | PCI_ROOT_RSRC_MEM64)) && (data & PCI_DATA_PREFETCHABLE))
            flags |= PCI_ROOT_RSRC_PREF;

        pr_info("pci-dt: range %s%s pci %lx cpu %lx size %lx\n", str,
                flags & PCI_ROOT_RSRC_PREF ? " prefetchable" : "", pci_address, cpu_address, size);

        if (flags != 0)
        {
            int st = root->add_resource(pci_root_resource{pci_address, cpu_address, size, flags});

            if (st < 0)
            {
                pr_err("pci-dt: error adding host bridge resource: %s\n", strerror(-st));
                return st;
            }
        }
    }

    return 0;
}

int init_root_bus(u16 segment, u8 bus_nr, device_tree::node *dev)
{
    auto bus = make_unique<pci_root>(segment, bus_nr);
    if (!bus)
        return -ENOMEM;

    bus->set_dt_node(dev);
    auto bus_raw = bus.get();

    if (int st = enumerate_root_bus_resources(bus_raw, dev); st < 0)
        return st;

    add_bus(bus_raw);

    bus->discover();
    bus->assign_resources();
    bus.release();

    return 0;
}

static int pci_root_probe(struct device *dev_)
{
    auto dev = (device_tree::node *) dev_;

    auto ecam = dev->get_resource(DEV_RESOURCE_FLAG_MEM);
    if (!ecam)
    {
        pr_err("error: pci-host-ecam-generic has no ecam range\n");
        return -EIO;
    }

    u8 start_bus = 0;
    u8 end_bus = 255;

    /* If bus-range is present, use that */
    u32 bus_range[2];

    if (dev->get_property("bus-range", bus_range, sizeof(bus_range)) == 0)
    {
        start_bus = fdt32_to_cpu(bus_range[0]);
        end_bus = fdt32_to_cpu(bus_range[1]);
    }

    int st = pci::add_ecam(0, start_bus, end_bus, ecam->start());

    if (st < 0)
        return st;
    pr_info("pci-dt: Found ECAM@%016lx for buses [%u, %u]\n", ecam->start(), start_bus, end_bus);

    return init_root_bus(0, start_bus, dev);
}

static driver pci_root_dt = {
    .name = "pci-root-devtree",
    .devids = pci_root_dt_ids,
    .probe = pci_root_probe,
    .bus_type_node = &pci_root_dt,
};

int pci_root_dt_init()
{
    device_tree::register_driver(&pci_root_dt);
    return 0;
}

DRIVER_INIT(pci_root_dt_init);

} // namespace pci

#endif
