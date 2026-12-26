/*
 * Copyright (c) 2026 Pedro Falcato
 * This file is part of Onyx, and is released under the terms of the GPLv2 License
 * check LICENSE at the root directory for more information
 *
 * SPDX-License-Identifier: GPL-2.0-only
 */

/* PCI resource assignment tests */

#include <initializer_list>

#include <onyx/array.h>

#include <host/test.h>

#include "fake_pci.h"

/* Same layout as QEMU's arm64 virt, with the IO window moved up from PCI address 0 */
static constexpr fake_range host_io{0x1000, 0xffff};
static constexpr fake_range host_mem{0x10000000, 0x3efeffff};
static constexpr fake_range host_mem64{0x8000000000, 0xffffffffff};

struct virt_host : public fake_pci_host
{
    virt_host()
    {
        add_window(host_io.base, 0x3eff1000, 0xf000, PCI_ROOT_RSRC_IO);
        add_window(host_mem.base, host_mem.base, 0x2eff0000, PCI_ROOT_RSRC_MEM);
        add_window(host_mem64.base, host_mem64.base, 0x8000000000, PCI_ROOT_RSRC_MEM64);
    }
};

static fake_pci_bus make_bus(std::initializer_list<fake_pci_function *> functions)
{
    fake_pci_bus bus{};
    unsigned int dev = 0;

    for (const auto function : functions)
        bus.add(function, dev++);
    return bus;
}

struct pci_bar_template
{
    unsigned long size;
    int type;
    bool valid;
};

class pci_function_template
{
    u16 vendor_id;
    u16 device_id;
    array<pci_bar_template, PCI_NR_BARS> bars;

public:
    constexpr pci_function_template() : bars{}
    {
        vendor_id = 0x1234;
        device_id = 0x1111;
    }

    constexpr pci_function_template &add_bar(unsigned int index, unsigned long size, int type)
    {
        auto &bar = bars[index];
        bar.size = size;
        bar.type = type;
        bar.valid = true;
        return *this;
    }

    fake_pci_function *build()
    {
        fake_pci_function *func = new fake_pci_function{vendor_id, device_id};
        unsigned int index = 0;

        for (auto &b : bars)
        {
            if (b.valid)
                func->add_bar(index, b.size, b.type);
            index++;
        }
        return func;
    }
};

constexpr pci_function_template make_pci_function(void)
{
    return pci_function_template{};
}

fake_pci_bridge *make_bridge(fake_pci_bus &&bus)
{
    return new fake_pci_bridge(cul::move(bus));
}

static fake_pci_bridge *find_bridge(fake_pci_host &host, const pci::device_address &addr)
{
    return static_cast<fake_pci_bridge *>(host.find_function(addr));
}

TEST(pci_resource, root_bus_bars)
{
    virt_host host;

    host.bus = make_bus({
        make_pci_function()
            .add_bar(0, 0x20000, FAKE_BAR_MEM32)
            .add_bar(1, 0x40, FAKE_BAR_IO)
            .build(),
        make_pci_function().add_bar(0, 0x1000, FAKE_BAR_MEM32).build(),
    });
    host.probe();

    auto &a = host.bus.at(0, 0);
    auto &b = host.bus.at(1, 0);

    EXPECT_TRUE(host_mem.contains(a.bar(0)));
    EXPECT_TRUE(host_io.contains(a.bar(1)));
    EXPECT_TRUE(host_mem.contains(b.bar(0)));
    EXPECT_FALSE(a.bar(0).overlaps(b.bar(0)));

    /* Drivers get their addresses from here */
    auto dev = host.root->find_device(0, 0);
    ASSERT_NONNULL(dev);
    auto res = dev->get_resource_busindex(DEV_RESOURCE_FLAG_MEM, 0);
    ASSERT_NONNULL(res);
    EXPECT_EQ(a.bar(0).base, res->start());
}

TEST(pci_resource, pref64_goes_above_4g)
{
    virt_host host;

    host.bus = make_bus({
        make_pci_function().add_bar(2, 0x4000, FAKE_BAR_MEM64 | FAKE_BAR_PREF).build(),
    });
    host.probe();

    EXPECT_TRUE(host_mem64.contains(host.bus.at(0, 0).bar(2)));
}

TEST(pci_resource, pref32_stays_below_4g)
{
    virt_host host;

    host.bus = make_bus({
        make_pci_function().add_bar(2, 0x4000, FAKE_BAR_MEM32 | FAKE_BAR_PREF).build(),
    });
    host.probe();

    EXPECT_TRUE(host_mem.contains(host.bus.at(0, 0).bar(2)));
}

TEST(pci_resource, nested_bridges)
{
    virt_host host;

    host.bus = make_bus({
        make_bridge(make_bus({
            make_bridge(make_bus({
                make_pci_function()
                    .add_bar(0, 0x20000, FAKE_BAR_MEM32)
                    .add_bar(2, 0x4000, FAKE_BAR_MEM64 | FAKE_BAR_PREF)
                    .add_bar(4, 0x100, FAKE_BAR_IO)
                    .build(),
            })),
        })),
    });
    host.probe();

    auto outer = find_bridge(host, {0, 0, 0, 0});
    auto inner = find_bridge(host, {0, 1, 0, 0});
    ASSERT_NONNULL(inner);
    auto dev = host.find_function({0, 2, 0, 0});
    ASSERT_NONNULL(dev);

    EXPECT_EQ(1u, outer->read(PCI_REGISTER_SECONDARY_BUS, 1));
    EXPECT_EQ(2u, outer->read(PCI_REGISTER_SUBORDINATE_BUS, 1));
    EXPECT_EQ(2u, inner->read(PCI_REGISTER_SECONDARY_BUS, 1));
    EXPECT_EQ(2u, inner->read(PCI_REGISTER_SUBORDINATE_BUS, 1));

    EXPECT_TRUE(outer->mem_window().contains(inner->mem_window()));
    EXPECT_TRUE(inner->mem_window().contains(dev->bar(0)));
    EXPECT_TRUE(outer->pref_window().contains(inner->pref_window()));
    EXPECT_TRUE(inner->pref_window().contains(dev->bar(2)));
    EXPECT_TRUE(outer->io_window().contains(inner->io_window()));
    EXPECT_TRUE(inner->io_window().contains(dev->bar(4)));
}

TEST(pci_resource, sibling_bridges_io)
{
    virt_host host;

    host.bus = make_bus({
        make_bridge(make_bus({
            make_pci_function().add_bar(0, 0x40, FAKE_BAR_IO).build(),
        })),
        make_bridge(make_bus({
            make_pci_function().add_bar(0, 0x40, FAKE_BAR_IO).build(),
        })),
    });
    host.probe();

    auto bridge0 = find_bridge(host, {0, 0, 0, 0});
    auto bridge1 = find_bridge(host, {0, 0, 1, 0});
    auto dev0 = host.find_function({0, 1, 0, 0});
    ASSERT_NONNULL(dev0);
    auto dev1 = host.find_function({0, 2, 0, 0});
    ASSERT_NONNULL(dev1);

    EXPECT_TRUE(bridge0->io_window().contains(dev0->bar(0)));
    EXPECT_TRUE(bridge1->io_window().contains(dev1->bar(0)));
    EXPECT_FALSE(bridge0->io_window().overlaps(bridge1->io_window()));
}

TEST(pci_resource, misaligned_window)
{
    static constexpr fake_range window{0x10001000, 0x10008fff};
    fake_pci_host host;

    /* The 16K BAR only fits at 0x10004000. The 4K BARs fill the 12K before it and the 4K after. */
    host.add_window(window.base, window.base, 0x8000, PCI_ROOT_RSRC_MEM);
    host.bus = make_bus({
        make_pci_function().add_bar(0, 0x4000, FAKE_BAR_MEM32).build(),
        make_pci_function().add_bar(0, 0x1000, FAKE_BAR_MEM32).build(),
        make_pci_function().add_bar(0, 0x1000, FAKE_BAR_MEM32).build(),
        make_pci_function().add_bar(0, 0x1000, FAKE_BAR_MEM32).build(),
        make_pci_function().add_bar(0, 0x1000, FAKE_BAR_MEM32).build(),
    });
    host.probe();

    EXPECT_EQ(0x10004000ul, host.bus.at(0, 0).bar(0).base);

    for (unsigned int i = 0; i < 5; i++)
    {
        const fake_range bar = host.bus.at(i, 0).bar(0);

        EXPECT_TRUE(window.contains(bar));
        for (unsigned int j = 0; j < i; j++)
            EXPECT_FALSE(bar.overlaps(host.bus.at(j, 0).bar(0)));
    }
}

TEST(pci_resource, window_alignment)
{
    fake_pci_host host;

    /* The first free address is only 1MB aligned, but the outer window needs 2MB */
    host.add_window(0x10100000, 0x10100000, 0x2eef0000, PCI_ROOT_RSRC_MEM);
    host.bus = make_bus({
        make_bridge(make_bus({
            make_bridge(make_bus({
                make_pci_function()
                    .add_bar(0, 0x100000, FAKE_BAR_MEM32)
                    .add_bar(1, 0x100000, FAKE_BAR_MEM32)
                    .build(),
            })),
            make_pci_function().add_bar(0, 0x200000, FAKE_BAR_MEM32).build(),
        })),
    });
    host.probe();

    auto outer = find_bridge(host, {0, 0, 0, 0});
    auto inner = find_bridge(host, {0, 1, 0, 0});
    ASSERT_NONNULL(inner);
    auto dev = host.find_function({0, 1, 1, 0});
    ASSERT_NONNULL(dev);

    EXPECT_TRUE(outer->mem_window().contains(inner->mem_window()));
    EXPECT_TRUE(outer->mem_window().contains(dev->bar(0)));
    EXPECT_FALSE(inner->mem_window().overlaps(dev->bar(0)));
    EXPECT_EQ(0x400000u, outer->mem_window().limit + 1 - outer->mem_window().base);
}

struct pref32_bridge : public fake_pci_bridge
{
    pref32_bridge(fake_pci_bus &&bus) : fake_pci_bridge{cul::move(bus)}
    {
        set_reg(PCI_REGISTER_PREF_MEMORY_BASE, sizeof(u16), 0, 0xfff0);
        set_reg(PCI_REGISTER_PREF_MEMORY_LIM, sizeof(u16), 0, 0xfff0);
        set_reg(PCI_REGISTER_UPPER_PREF_BASE, sizeof(u32), 0, 0);
        set_reg(PCI_REGISTER_UPPER_PREF_LIM, sizeof(u32), 0, 0);
    }
};

struct nopref_bridge : public pref32_bridge
{
    nopref_bridge(fake_pci_bus &&bus) : pref32_bridge{cul::move(bus)}
    {
        set_reg(PCI_REGISTER_PREF_MEMORY_BASE, sizeof(u16), 0, 0);
        set_reg(PCI_REGISTER_PREF_MEMORY_LIM, sizeof(u16), 0, 0);
    }
};

/* Claims to have a 64-bit prefetchable window, but hardwires the upper bits to 0 */
struct fake_pref64_bridge : public fake_pci_bridge
{
    fake_pref64_bridge(fake_pci_bus &&bus) : fake_pci_bridge{cul::move(bus)}
    {
        set_reg(PCI_REGISTER_UPPER_PREF_BASE, sizeof(u32), 0, 0);
        set_reg(PCI_REGISTER_UPPER_PREF_LIM, sizeof(u32), 0, 0);
    }
};

static fake_pci_function *make_mem_function()
{
    return make_pci_function()
        .add_bar(0, 0x4000, FAKE_BAR_MEM32)
        .add_bar(1, 0x200000, FAKE_BAR_MEM32 | FAKE_BAR_PREF)
        .add_bar(2, 0x400000, FAKE_BAR_MEM64 | FAKE_BAR_PREF)
        .build();
}

TEST(pci_resource, bridge_pref64_window)
{
    virt_host host;

    /* BAR 1 is prefetchable but 32-bit, so it can't go in a window above 4GB */
    host.bus = make_bus({make_bridge(make_bus({make_mem_function()}))});
    host.probe();

    auto bridge = find_bridge(host, {0, 0, 0, 0});
    auto dev = host.find_function({0, 1, 0, 0});
    ASSERT_NONNULL(dev);

    EXPECT_TRUE(bridge->mem_window().contains(dev->bar(0)));
    EXPECT_TRUE(bridge->mem_window().contains(dev->bar(1)));
    EXPECT_TRUE(bridge->pref_window().contains(dev->bar(2)));
    EXPECT_TRUE(host_mem.contains(bridge->mem_window()));
    EXPECT_TRUE(host_mem64.contains(bridge->pref_window()));
}

TEST(pci_resource, bridge_pref32_window)
{
    virt_host host;

    host.bus = make_bus({new pref32_bridge(make_bus({make_mem_function()}))});
    host.probe();

    auto bridge = find_bridge(host, {0, 0, 0, 0});
    auto dev = host.find_function({0, 1, 0, 0});
    ASSERT_NONNULL(dev);

    EXPECT_TRUE(bridge->mem_window().contains(dev->bar(0)));
    EXPECT_TRUE(bridge->pref_window().contains(dev->bar(1)));
    EXPECT_TRUE(bridge->pref_window().contains(dev->bar(2)));
    EXPECT_TRUE(host_mem.contains(bridge->mem_window()));
    EXPECT_TRUE(host_mem.contains(bridge->pref_window()));
    EXPECT_FALSE(bridge->mem_window().overlaps(bridge->pref_window()));
}

TEST(pci_resource, bridge_no_pref_window)
{
    virt_host host;

    host.bus = make_bus({new nopref_bridge(make_bus({make_mem_function()}))});
    host.probe();

    auto bridge = find_bridge(host, {0, 0, 0, 0});
    auto dev = host.find_function({0, 1, 0, 0});
    ASSERT_NONNULL(dev);

    for (unsigned int i = 0; i < 3; i++)
        EXPECT_TRUE(bridge->mem_window().contains(dev->bar(i)));
    EXPECT_TRUE(host_mem.contains(bridge->mem_window()));
}

TEST(pci_resource, nested_pref64_behind_pref32)
{
    virt_host host;

    /* The outer bridge can't forward anything above 4GB */
    host.bus = make_bus({
        new pref32_bridge(make_bus({
            make_bridge(make_bus({make_mem_function()})),
        })),
    });
    host.probe();

    auto outer = find_bridge(host, {0, 0, 0, 0});
    auto inner = find_bridge(host, {0, 1, 0, 0});
    auto dev = host.find_function({0, 2, 0, 0});
    ASSERT_NONNULL(dev);

    EXPECT_TRUE(host_mem.contains(outer->pref_window()));
    EXPECT_TRUE(outer->pref_window().contains(inner->pref_window()));
    EXPECT_TRUE(outer->mem_window().contains(inner->mem_window()));
    EXPECT_TRUE(inner->mem_window().contains(dev->bar(1)));
    EXPECT_TRUE(inner->pref_window().contains(dev->bar(2)));
}

TEST(pci_resource, nested_pref32_behind_pref64)
{
    virt_host host;

    /* The outer prefetchable window is above 4GB, where the inner one can't go */
    host.bus = make_bus({
        make_bridge(make_bus({
            new pref32_bridge(make_bus({make_mem_function()})),
        })),
    });
    host.probe();

    auto outer = find_bridge(host, {0, 0, 0, 0});
    auto inner = find_bridge(host, {0, 1, 0, 0});
    auto dev = host.find_function({0, 2, 0, 0});
    ASSERT_NONNULL(dev);

    EXPECT_TRUE(host_mem.contains(outer->mem_window()));
    EXPECT_TRUE(outer->mem_window().contains(inner->mem_window()));
    EXPECT_TRUE(outer->mem_window().contains(inner->pref_window()));
    EXPECT_TRUE(inner->pref_window().contains(dev->bar(1)));
    EXPECT_TRUE(inner->pref_window().contains(dev->bar(2)));
}

TEST(pci_resource, bridge_fake_pref64_window)
{
    virt_host host;

    /* Either window is fine, as long as it's below 4GB */
    host.bus = make_bus({new fake_pref64_bridge(make_bus({make_mem_function()}))});
    host.probe();

    auto bridge = find_bridge(host, {0, 0, 0, 0});
    auto dev = host.find_function({0, 1, 0, 0});
    ASSERT_NONNULL(dev);

    EXPECT_TRUE(host_mem.contains(dev->bar(2)));
    EXPECT_TRUE(bridge->mem_window().contains(dev->bar(2)) ||
                bridge->pref_window().contains(dev->bar(2)));
}

TEST(pci_resource, nested_pref64_behind_no_pref)
{
    virt_host host;

    host.bus = make_bus({
        new nopref_bridge(make_bus({
            make_bridge(make_bus({make_mem_function()})),
        })),
    });
    host.probe();

    auto outer = find_bridge(host, {0, 0, 0, 0});
    auto inner = find_bridge(host, {0, 1, 0, 0});
    auto dev = host.find_function({0, 2, 0, 0});
    ASSERT_NONNULL(dev);

    EXPECT_TRUE(outer->mem_window().contains(inner->mem_window()));
    EXPECT_TRUE(outer->mem_window().contains(inner->pref_window()));
    EXPECT_TRUE(inner->pref_window().contains(dev->bar(2)));
}

TEST(pci_resource, host_pref_window)
{
    static constexpr fake_range host_pref64{0x10000000000, 0x100ffffffff};
    virt_host host;

    host.add_window(host_pref64.base, host_pref64.base, 0x100000000,
                    PCI_ROOT_RSRC_MEM64 | PCI_ROOT_RSRC_PREF);
    host.bus = make_bus({
        make_pci_function()
            .add_bar(0, 0x4000, FAKE_BAR_MEM64)
            .add_bar(2, 0x4000, FAKE_BAR_MEM64 | FAKE_BAR_PREF)
            .build(),
    });
    host.probe();

    EXPECT_TRUE(host_mem64.contains(host.bus.at(0, 0).bar(0)));
    EXPECT_TRUE(host_pref64.contains(host.bus.at(0, 0).bar(2)));
}

TEST(pci_resource, busmastering_enables_bridges)
{
    virt_host host;

    /* Only the bridges above the device should get bus mastering */
    host.bus = make_bus({
        make_bridge(make_bus({
            make_bridge(make_bus({
                make_pci_function().add_bar(0, 0x20000, FAKE_BAR_MEM32).build(),
            })),
        })),
        make_bridge(make_bus({
            make_pci_function().add_bar(0, 0x20000, FAKE_BAR_MEM32).build(),
        })),
    });
    host.probe();

    auto bus_master = [&](const pci::device_address &addr) -> bool {
        return host.find_function(addr)->read(PCI_REGISTER_COMMAND, 2) & PCI_COMMAND_BUS_MASTER;
    };

    auto dev = host.root->find_child_bus(1)->find_child_bus(2)->find_device(0, 0);
    ASSERT_NONNULL(dev);
    EXPECT_FALSE(bus_master({0, 0, 0, 0}));

    dev->enable_busmastering();
    EXPECT_TRUE(bus_master({0, 2, 0, 0}));
    EXPECT_TRUE(bus_master({0, 1, 0, 0}));
    EXPECT_TRUE(bus_master({0, 0, 0, 0}));
    EXPECT_FALSE(bus_master({0, 0, 1, 0}));
}
