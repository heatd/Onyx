/*
 * Copyright (c) 2023 - 2026 Pedro Falcato
 * This file is part of Onyx, and is released under the terms of the GPLv2 License
 * check LICENSE at the root directory for more information
 *
 * SPDX-License-Identifier: GPL-2.0-only
 */

#include <onyx/arm64/gic.h>
#include <onyx/bits.h>
#include <onyx/dev.h>
#include <onyx/dev_resource.h>
#include <onyx/device_tree.h>
#include <onyx/init.h>
#include <onyx/platform.h>

#include <onyx/hwregister.hpp>

class gic_chip
{
private:
    device_tree::node *node_;
    hw_range gicd_range;
    hw_range gicc_range;
    unsigned int nr_irqs{0};

public:
    gic_chip(device_tree::node *node, hw_range &&gicd, hw_range &&gicc)
        : node_{node}, gicd_range{gicd}, gicc_range{gicc}
    {
    }

    int init();
    void unmask(unsigned int irqn);
    void mask(unsigned int irqn);
    unsigned int claim();
    void eoi(unsigned int irqn);
    void set_level(unsigned int irqn, bool level);
    void enable_cpu_interface(void);
    void send_sgi(u32 sgi, u8 mask);
};

#define SGI_NEEDS_RESCHED 0
#define SGI_IPI           1

static u8 gic_cpu_map[CONFIG_SMP_NR_CPUS];

void gic_chip::send_sgi(u32 sgi, u8 mask)
{
    DCHECK(sgi < 16);
    /* Order anything we wrote previously with the IPI */
    smp_wmb();
    gicd_range.write32(GICD_SGIR, ((u32) mask) << 16 | sgi);
}

void gic_chip::enable_cpu_interface()
{
    unsigned int cpu = get_cpu_nr();

    gicc_range.write32(GICC_CTLR, GICC_CTLR_ENABLE);
    gicc_range.write32(GICC_PMR, 0xff);
    unmask(SGI_NEEDS_RESCHED);
    unmask(SGI_IPI);

    /* GICv2 (which is the only variant we currently support) cannot handle more than 8 CPUs. Oops.
     * How the heck was this system assembled?
     */
    CHECK(cpu < 8);
    gic_cpu_map[cpu] = gicd_range.read32(GICD_ITARGETSR(0)) & 0xff;
    pr_info("gic: cpu%u => interface mask %x\n", cpu, gic_cpu_map[cpu]);
}

int gic_chip::init()
{
    // First, disable all kinds of interrupt forwarding
    gicd_range.write32(GICD_CTLR, 0);

    // Get the number of irqs implemented
    auto typer = gicd_range.read32(GICD_TYPER);
    nr_irqs = (GICD_TYPER_ITLINESNUMBER(typer) + 1) * 32;
    printk("gic: nr_irqs implemented: %u\n", nr_irqs);

    const auto iidr = gicd_range.read32(GICD_IIDR);
    printk("gic: implementer: %x\n", iidr);

    // Disable all interrupts
    for (unsigned int irq = 0; irq < nr_irqs; irq += 32)
        gicd_range.write32(GICD_ICENABLER(irq), 0xffffffff);

    // Enable the CPU interface
    enable_cpu_interface();
    gicd_range.write32(GICD_CTLR, GICD_CTLR_ENABLE);
    return 0;
}

void gic_chip::unmask(unsigned int irqn)
{
    gicd_range.write32(GICD_ISENABLER(irqn), (1U << (irqn % 32)));
}

void gic_chip::mask(unsigned int irqn)
{
    gicd_range.write32(GICD_ICENABLER(irqn), (1U << (irqn % 32)));
}

unsigned int gic_chip::claim()
{
    return gicc_range.read32(GICC_IAR);
}

void gic_chip::eoi(unsigned int irqn)
{
    gicc_range.write32(GICC_EOIR, irqn);
}

void gic_chip::set_level(unsigned int irqn, bool level)
{
    u32 icfgr = gicd_range.read32(GICD_ICFGR(irqn));
    const u32 bitpos = ((irqn % 16) * 2) + 1;

    icfgr &= ~(1U << bitpos);
    gicd_range.write32(GICD_ICFGR(irqn), icfgr | (((u32) !level) << bitpos));
}

static gic_chip *irqchip;

int gic_probe(device *dev)
{
    auto gicd_res = dev->get_resource(DEV_RESOURCE_FLAG_MEM);
    auto gicc_res = dev->get_resource(DEV_RESOURCE_FLAG_MEM, 1);

    if (!gicd_res || !gicc_res)
    {
        printf("gic: device tree node did not have GICD and GICC memory ranges\n");
        return -EIO;
    }

    hw_range gicd_range{gicd_res};
    hw_range gicc_range{gicc_res};

    if (!gicd_range.init(gicd_res) || !gicc_range.init(gicc_res))
    {
        printf("gic: Failed to initialize gicd/gicc hardware ranges\n");
        return -EIO;
    }

    irqchip = new gic_chip{(device_tree::node *) dev, cul::move(gicd_range), cul::move(gicc_range)};
    if (!irqchip)
        return -ENOMEM;
    return irqchip->init();
}

static const char *gic_compatible_ids[] = {"arm,cortex-a15-gic",
                                           /* TODO(pedro): more ids */ nullptr};

static driver gic_driver = {
    .name = "gic",
    .devids = gic_compatible_ids,
    .probe = gic_probe,
    .bus_type_node = &gic_driver,
};

void gic_init()
{
    device_tree::register_driver(&gic_driver);
}

int platform_install_irq(unsigned int irqn, struct interrupt_handler *h)
{
    CHECK(irqchip != nullptr);
    irqchip->unmask(irqn);
    // TODO: edge, level, etc
    return 0;
}

void platform_mask_irq(unsigned int irq)
{
    CHECK(irqchip != nullptr);
    irqchip->mask(irq);
}

#define INTC_FL_EDGE_LOW_TO_HIGH  (1 << 0)
#define INTC_FL_EDGE_HIGH_TO_LOW  (1 << 1)
#define INTC_FL_LEVEL_LOW_TO_HIGH (1 << 2)
#define INTC_FL_LEVEL_HIGH_TO_LOW (1 << 3)

int platform_parse_dt_int(const void *data, int len, struct irq_desc *desc)
{
    const fdt32_t *p = (fdt32_t *) data;
    /* GIC interrupt-cells are 3-length */
    if (len != 3)
        return -EINVAL;

    if (fdt32_to_cpu(p[0]) == 1)
    {
        pr_err("gic: PPIs not handled yet.\n");
        return -EIO;
    }

    if (count_bits(fdt32_to_cpu(p[2])) != 1)
    {
        pr_err("gic: More than one bit set in interrupt-cells? for SPI... %x\n",
               fdt32_to_cpu(p[2]));
        return -EINVAL;
    }

    /* SPIs start at 32 */
    desc->gsi = fdt32_to_cpu(p[1]) + 32;
    switch (fdt32_to_cpu(p[2]))
    {
        case INTC_FL_EDGE_LOW_TO_HIGH:
            desc->level = false;
            break;
        case INTC_FL_LEVEL_LOW_TO_HIGH:
            desc->level = true;
            break;
        default:
            /* We don't need to handle active low for SPIs, as it is not supported by the GIC. */
            pr_err("gic: invalid trigger type %x for SPI %u\n", fdt32_to_cpu(p[2]),
                   fdt32_to_cpu(p[1]));
            return -EINVAL;
    }
    desc->active_high = true;
    return 0;
}

void platform_apply_irqdesc(struct irq_desc *desc)
{
    irqchip->set_level(desc->gsi, desc->level);
}

void arm64_init_pcpu_gic(void)
{
    irqchip->enable_cpu_interface();
}

extern "C" void cpu_send_resched(unsigned int cpu)
{
    if (cpu == get_cpu_nr())
        return;
    if (WARN_ON(gic_cpu_map[cpu] == 0))
        return;
    irqchip->send_sgi(SGI_NEEDS_RESCHED, gic_cpu_map[cpu]);
}

extern "C" void cpu_send_sync_notif(unsigned int cpu)
{
    irqchip->send_sgi(SGI_IPI, gic_cpu_map[cpu]);
}

unsigned int arm64_irq_claim()
{
    CHECK(irqchip != nullptr);
    return irqchip->claim();
}

void arm64_irq_eoi(unsigned int irqn)
{
    CHECK(irqchip != nullptr);
    return irqchip->eoi(irqn);
}

INIT_LEVEL_EARLY_PLATFORM_ENTRY(gic_init);
