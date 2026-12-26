/*
 * Copyright (c) 2026 Pedro Falcato
 * This file is part of Onyx, and is released under the terms of the GPLv2 License
 * check LICENSE at the root directory for more information
 *
 * SPDX-License-Identifier: GPL-2.0-only
 */

/* PCI enumeration and resource assignment tests, using the topologies of real machines */

#include <host/test.h>

#include "fake_pci.h"

static constexpr u64 KiB = 1ul << 10;
static constexpr u64 MiB = 1ul << 20;
static constexpr u64 GiB = 1ul << 30;

static constexpr u32 IO = FAKE_BAR_IO;
static constexpr u32 MEM32 = FAKE_BAR_MEM32;
static constexpr u32 MEM64 = FAKE_BAR_MEM64;
static constexpr u32 PREF32 = FAKE_BAR_MEM32 | FAKE_BAR_PREF;
static constexpr u32 PREF64 = FAKE_BAR_MEM64 | FAKE_BAR_PREF;

#define WIN_IO   (1U << 0)
#define WIN_MEM  (1U << 1)
#define WIN_PREF (1U << 2)

enum class bridge_io
{
    none,
    io16,
    io32
};

struct topo_bar
{
    unsigned int index;
    u64 size; /* 0 if there's no BAR */
    u32 type; /* FAKE_BAR_* */
};

struct topo_function
{
    u8 bus;
    u8 device;
    u8 function;
    topo_bar bars[PCI_NR_BARS];

    /* Bridges only. The kernel should come up with these bus numbers and open windows. */
    u8 secondary;
    u8 subordinate;
    unsigned int windows;
    bridge_io io;

    bool is_bridge() const
    {
        return secondary != 0;
    }
};

static constexpr topo_function bridge(u8 bus, u8 device, u8 function, u8 secondary, u8 subordinate,
                                      unsigned int windows, bridge_io io = bridge_io::io32,
                                      topo_bar bar = {})
{
    return {bus, device, function, {bar}, secondary, subordinate, windows, io};
}

struct topo_host_window
{
    u64 pci_start;
    u64 cpu_start;
    u64 size;
    unsigned int flags; /* PCI_ROOT_RSRC_* */

    fake_range range() const
    {
        return {pci_start, pci_start + size - 1};
    }
};

struct topo_bridge : public fake_pci_bridge
{
    topo_bridge(bridge_io io) : fake_pci_bridge{fake_pci_bus{}}
    {
        if (io == bridge_io::io32)
            return;

        const u8 writable = io == bridge_io::io16 ? 0xf0 : 0;
        set_reg(PCI_REGISTER_IO_BASE, sizeof(u8), 0, writable);
        set_reg(PCI_REGISTER_IO_LIMIT, sizeof(u8), 0, writable);
        set_reg(PCI_REGISTER_UPPER_IO_BASE, sizeof(u16), 0, 0);
        set_reg(PCI_REGISTER_UPPER_IO_LIMIT, sizeof(u16), 0, 0);
    }
};

/* A BAR, or a bridge's window */
struct topo_claim
{
    const topo_function *func;
    const char *name;
    fake_range range;
    u32 type; /* FAKE_BAR_* */
};

#define TOPO_EXPECT(func, cond, fmt, ...)                                                       \
    do                                                                                          \
    {                                                                                           \
        if (!(cond))                                                                            \
            host_test_fail(__FILE__, __LINE__, "%02x:%02x.%x: " fmt, (func).bus, (func).device, \
                           (func).function, ##__VA_ARGS__);                                     \
    } while (0)

class topology
{
    static constexpr unsigned int MAX_FUNCTIONS = 64;

    fake_pci_host host;
    const topo_host_window *windows;
    unsigned int nr_windows;
    const topo_function *functions;
    unsigned int nr_functions;
    fake_pci_function *fakes[MAX_FUNCTIONS];
    topo_claim claims[MAX_FUNCTIONS * PCI_NR_BARS];
    unsigned int nr_claims;

    topo_bridge *bridge_to(u8 bus)
    {
        for (unsigned int i = 0; i < nr_functions; i++)
        {
            if (functions[i].is_bridge() && functions[i].secondary == bus)
                return static_cast<topo_bridge *>(fakes[i]);
        }

        return nullptr;
    }

    static pci::pci_bus *find_kernel_bus(pci::pci_bus *bus, u8 nr)
    {
        pci::pci_bus *ret = bus->get_bus_nr() == nr ? bus : nullptr;

        bus->for_every_child_bus([&](::bus *child) -> bool {
            if (!ret)
                ret = find_kernel_bus(static_cast<pci::pci_bus *>(child), nr);
            return !ret;
        });

        return ret;
    }

    static unsigned int count_kernel_devices(pci::pci_bus *bus)
    {
        unsigned int count = 0;

        bus->for_every_device([&](device *) -> bool {
            count++;
            return true;
        });

        bus->for_every_child_bus([&](::bus *child) -> bool {
            count += count_kernel_devices(static_cast<pci::pci_bus *>(child));
            return true;
        });

        return count;
    }

    const topo_host_window *host_window_of(const topo_claim &claim) const
    {
        for (unsigned int i = 0; i < nr_windows; i++)
        {
            const auto &win = windows[i];

            if (!!(win.flags & PCI_ROOT_RSRC_IO) != !!(claim.type & FAKE_BAR_IO))
                continue;
            if ((win.flags & PCI_ROOT_RSRC_PREF) && !(claim.type & FAKE_BAR_PREF))
                continue;
            if (win.range().contains(claim.range))
                return &win;
        }

        return nullptr;
    }

    bool is_forwarded(const topo_claim &claim)
    {
        const auto upstream = bridge_to(claim.func->bus);

        if (!upstream)
            return host_window_of(claim) != nullptr;
        if (claim.type & FAKE_BAR_IO)
            return upstream->io_window().contains(claim.range);
        return upstream->mem_window().contains(claim.range) ||
               ((claim.type & FAKE_BAR_PREF) && upstream->pref_window().contains(claim.range));
    }

    void check_window(const topo_function &func, unsigned int win, const char *name,
                      fake_range range, u32 type)
    {
        const bool expected = func.windows & win;

        TOPO_EXPECT(func, range.enabled() == expected, "%s [%lx, %lx] should be %s", name,
                    range.base, range.limit, expected ? "open" : "closed");
        if (range.enabled())
            claims[nr_claims++] = {&func, name, range, type};
    }

    void check_bridge(const topo_function &func, topo_bridge *br)
    {
        const unsigned int primary = br->read(PCI_REGISTER_PRIMARY_BUS, sizeof(u8));
        const unsigned int secondary = br->read(PCI_REGISTER_SECONDARY_BUS, sizeof(u8));
        const unsigned int subordinate = br->read(PCI_REGISTER_SUBORDINATE_BUS, sizeof(u8));

        TOPO_EXPECT(func,
                    primary == func.bus && secondary == func.secondary &&
                        subordinate == func.subordinate,
                    "bad bus numbers: primary %02x secondary %02x subordinate %02x", primary,
                    secondary, subordinate);

        /* With no IO window the registers are all 0, which would look like [0, fff] */
        if (func.io != bridge_io::none)
            check_window(func, WIN_IO, "IO window", br->io_window(), FAKE_BAR_IO);
        check_window(func, WIN_MEM, "memory window", br->mem_window(), FAKE_BAR_MEM32);
        check_window(func, WIN_PREF, "prefetchable window", br->pref_window(), PREF64);
    }

    void check_bars(const topo_function &func, const fake_pci_function *fake, pci::pci_device *dev)
    {
        static const char *const names[] = {"BAR0", "BAR1", "BAR2", "BAR3", "BAR4", "BAR5"};
        unsigned int nr_bars = 0;
        unsigned int nr_resources = 0;

        for (const auto &bar : func.bars)
        {
            if (bar.size == 0)
                continue;

            const char *name = names[bar.index];
            const fake_range range = fake->bar(bar.index);
            const topo_claim claim{&func, name, range, bar.type};

            claims[nr_claims++] = claim;
            nr_bars++;

            const auto res = dev->get_resource_busindex(
                bar.type & FAKE_BAR_IO ? DEV_RESOURCE_FLAG_IO_PORT : DEV_RESOURCE_FLAG_MEM,
                bar.index);
            TOPO_EXPECT(func, res != nullptr, "the kernel didn't find %s", name);
            if (!res)
                continue;

            TOPO_EXPECT(func, res->size() == bar.size, "%s has size %lx, but the kernel says %lx",
                        name, bar.size, res->size());

            const auto win = host_window_of(claim);
            TOPO_EXPECT(func, win != nullptr, "%s [%lx, %lx] isn't in any host window", name,
                        range.base, range.limit);
            if (!win)
                continue;

            const u64 cpu_address = win->cpu_start + (range.base - win->pci_start);
            TOPO_EXPECT(func, res->start() == cpu_address,
                        "%s is at CPU address %lx, but the kernel says %lx", name, cpu_address,
                        res->start());
        }

        dev->for_every_resource([&](dev_resource *) -> bool {
            nr_resources++;
            return true;
        });

        TOPO_EXPECT(func, nr_resources == nr_bars, "has %u BARs, but the kernel found %u", nr_bars,
                    nr_resources);
    }

    void check_function(unsigned int index)
    {
        const auto &func = functions[index];
        const auto fake = fakes[index];

        /* Routed using the bus numbers that the kernel programmed */
        const auto found = host.find_function({0, func.bus, func.device, func.function});
        TOPO_EXPECT(func, found == fake, "config space accesses don't get here");

        const auto bus = find_kernel_bus(host.root, func.bus);
        const auto dev = bus ? bus->find_device(func.device, func.function) : nullptr;
        TOPO_EXPECT(func, dev != nullptr, "the kernel didn't find this function");
        if (!dev)
            return;

        const unsigned int first_claim = nr_claims;
        check_bars(func, fake, dev);
        if (func.is_bridge())
            check_bridge(func, static_cast<topo_bridge *>(fake));

        const u64 command = fake->read(PCI_REGISTER_COMMAND, sizeof(u16));
        for (unsigned int i = first_claim; i < nr_claims; i++)
        {
            const u64 needed =
                claims[i].type & FAKE_BAR_IO ? PCI_COMMAND_IOSPACE : PCI_COMMAND_MEMORY_SPACE;
            TOPO_EXPECT(func, command & needed, "%s isn't being decoded", claims[i].name);
        }
    }

    /* Bridge windows are claims too, so checking each bus on its own covers the whole hierarchy */
    void check_claims()
    {
        for (unsigned int i = 0; i < nr_claims; i++)
        {
            const auto &a = claims[i];

            TOPO_EXPECT(*a.func, is_forwarded(a), "%s [%lx, %lx] isn't in a window above it",
                        a.name, a.range.base, a.range.limit);

            for (unsigned int j = 0; j < i; j++)
            {
                const auto &b = claims[j];

                if (a.func->bus != b.func->bus || (a.type & FAKE_BAR_IO) != (b.type & FAKE_BAR_IO))
                    continue;
                TOPO_EXPECT(*a.func, !a.range.overlaps(b.range),
                            "%s [%lx, %lx] overlaps with %02x:%02x.%x's %s [%lx, %lx]", a.name,
                            a.range.base, a.range.limit, b.func->bus, b.func->device,
                            b.func->function, b.name, b.range.base, b.range.limit);
            }
        }
    }

public:
    /* functions needs to be sorted by address, so that bridges come before what's behind them */
    template <unsigned int NrWindows, unsigned int NrFunctions>
    topology(const topo_host_window (&windows)[NrWindows],
             const topo_function (&functions)[NrFunctions])
        : windows{windows}, nr_windows{NrWindows}, functions{functions}, nr_functions{0}, fakes{},
          claims{}, nr_claims{0}
    {
        static_assert(NrFunctions <= MAX_FUNCTIONS);

        for (const auto &win : windows)
            host.add_window(win.pci_start, win.cpu_start, win.size, win.flags);

        for (const auto &func : functions)
        {
            const auto upstream = bridge_to(func.bus);
            auto fake =
                func.is_bridge() ? new topo_bridge{func.io} : new fake_pci_function{0x1234, 0x1111};

            for (const auto &bar : func.bars)
            {
                if (bar.size != 0)
                    fake->add_bar(bar.index, bar.size, bar.type);
            }

            (upstream ? upstream->secondary : host.bus).add(fake, func.device, func.function);
            fakes[nr_functions++] = fake;
        }
    }

    void probe_and_check()
    {
        host.probe();

        for (unsigned int i = 0; i < nr_functions; i++)
            check_function(i);
        check_claims();

        const unsigned int found = count_kernel_devices(host.root);
        if (found != nr_functions)
            host_test_fail(__FILE__, __LINE__, "there are %u functions, but the kernel found %u",
                           nr_functions, found);
    }
};

/* clang-format off */

/* Raspberry Pi 5, external PCIe connector with an NVMe SSD */
static constexpr topo_host_window rpi5_ext_windows[] = {
    {0x80000000, 0x1b80000000, 0x80000000, PCI_ROOT_RSRC_MEM},
    {0x400000000, 0x1800000000, 0x380000000, PCI_ROOT_RSRC_MEM64 | PCI_ROOT_RSRC_PREF},
};

static constexpr topo_function rpi5_ext[] = {
    bridge(0x00, 0x00, 0, 0x01, 0x01, WIN_MEM, bridge_io::none),
    {0x01, 0x00, 0, {{0, 16 * KiB, MEM64}}},
};

/* RPI 5, RP1 southbridge */
static constexpr topo_host_window rpi5_rp1_windows[] = {
    {0, 0x1f00000000, 0xfffffffc, PCI_ROOT_RSRC_MEM},
    {0x400000000, 0x1c00000000, 0x300000000, PCI_ROOT_RSRC_MEM64 | PCI_ROOT_RSRC_PREF},
};

static constexpr topo_function rpi5_rp1[] = {
    bridge(0x00, 0x00, 0, 0x01, 0x01, WIN_MEM, bridge_io::none),
    {0x01, 0x00, 0, {{0, 16 * KiB, MEM32}, {1, 4 * MiB, MEM32}, {2, 64 * KiB, MEM32}}},
};

/* AMD AM5 pretend-PCI-windows for a desktop */
static constexpr topo_host_window am5_desktop_windows[] = {
    {0x1000, 0x1000, 0xf000, PCI_ROOT_RSRC_IO},
    {0xd0000000, 0xd0000000, 256 * MiB, PCI_ROOT_RSRC_MEM},
    {0xf000000000, 0xf000000000, 64 * GiB, PCI_ROOT_RSRC_MEM64},
};

static constexpr topo_function am5_desktop[] = {
    {0x00, 0x00, 0},
    {0x00, 0x00, 2},
    {0x00, 0x01, 0},
    bridge(0x00, 0x01, 1, 0x01, 0x01, WIN_IO | WIN_MEM | WIN_PREF),
    bridge(0x00, 0x01, 2, 0x02, 0x02, WIN_MEM),
    {0x00, 0x02, 0},
    bridge(0x00, 0x02, 1, 0x03, 0x0f, WIN_IO | WIN_MEM | WIN_PREF),
    {0x00, 0x03, 0},
    {0x00, 0x04, 0},
    {0x00, 0x08, 0},
    bridge(0x00, 0x08, 1, 0x10, 0x10, WIN_IO | WIN_MEM | WIN_PREF),
    bridge(0x00, 0x08, 3, 0x11, 0x11, WIN_MEM),
    {0x00, 0x14, 0},
    {0x00, 0x14, 3},
    {0x00, 0x18, 0},
    {0x00, 0x18, 1},
    {0x00, 0x18, 2},
    {0x00, 0x18, 3},
    {0x00, 0x18, 4},
    {0x00, 0x18, 5},
    {0x00, 0x18, 6},
    {0x00, 0x18, 7},

    {0x01, 0x00, 0, {{0, 64 * MiB, MEM32}, {1, 16 * GiB, PREF64}, {3, 32 * MiB, PREF64},
                     {5, 128, IO}}},
    {0x01, 0x00, 1, {{0, 16 * KiB, MEM32}}},

    {0x02, 0x00, 0, {{0, 16 * KiB, MEM64}}},

    bridge(0x03, 0x00, 0, 0x04, 0x0f, WIN_IO | WIN_MEM | WIN_PREF),
    bridge(0x04, 0x00, 0, 0x05, 0x05, 0),
    bridge(0x04, 0x04, 0, 0x06, 0x06, 0),
    bridge(0x04, 0x05, 0, 0x07, 0x07, 0),
    bridge(0x04, 0x06, 0, 0x08, 0x08, 0),
    bridge(0x04, 0x07, 0, 0x09, 0x09, 0),
    bridge(0x04, 0x08, 0, 0x0a, 0x0a, 0),
    bridge(0x04, 0x09, 0, 0x0b, 0x0b, WIN_IO | WIN_MEM),
    bridge(0x04, 0x0a, 0, 0x0c, 0x0c, WIN_IO | WIN_MEM),
    bridge(0x04, 0x0b, 0, 0x0d, 0x0d, WIN_MEM | WIN_PREF),
    bridge(0x04, 0x0c, 0, 0x0e, 0x0e, WIN_MEM, bridge_io::io16),
    bridge(0x04, 0x0d, 0, 0x0f, 0x0f, WIN_MEM, bridge_io::io16),

    {0x0b, 0x00, 0, {{0, 1 * MiB, MEM32}, {2, 32, IO}, {3, 16 * KiB, MEM32}}},
    {0x0c, 0x00, 0, {{0, 256, IO}, {2, 64 * KiB, MEM64}, {4, 16 * KiB, MEM64}}},
    {0x0d, 0x00, 0, {{0, 1 * MiB, PREF64}, {2, 32 * KiB, MEM64}}},
    {0x0e, 0x00, 0, {{0, 32 * KiB, MEM64}}},
    {0x0f, 0x00, 0, {{5, 1 * KiB, MEM32}}},

    {0x10, 0x00, 0, {{0, 256 * MiB, PREF64}, {2, 2 * MiB, PREF64}, {4, 256, IO},
                     {5, 512 * KiB, MEM32}}},
    {0x10, 0x00, 1, {{0, 16 * KiB, MEM32}}},
    {0x10, 0x00, 2, {{2, 1 * MiB, MEM32}, {5, 8 * KiB, MEM32}}},
    {0x10, 0x00, 3, {{0, 1 * MiB, MEM64}}},
    {0x10, 0x00, 4, {{0, 1 * MiB, MEM64}}},
    {0x10, 0x00, 6, {{0, 32 * KiB, MEM32}}},

    {0x11, 0x00, 0, {{0, 1 * MiB, MEM64}}},
};

/* QEMU -machine q35 -m 512M windows */
static constexpr topo_host_window qemu_q35_windows[] = {
    {0x1000, 0x1000, 0xf000, PCI_ROOT_RSRC_IO},
    {0x20000000, 0x20000000, 0x90000000, PCI_ROOT_RSRC_MEM},
    {0xc0000000, 0xc0000000, 0x3ec00000, PCI_ROOT_RSRC_MEM},
    {0x100000000, 0x100000000, 32 * GiB, PCI_ROOT_RSRC_MEM64},
};

static constexpr topo_function qemu_q35[] = {
    {0x00, 0x00, 0},

    {0x00, 0x01, 0, {{0, 16 * MiB, PREF32}, {2, 4 * KiB, MEM32}}},
    {0x00, 0x02, 0, {{0, 4 * KiB, MEM32}}},
    {0x00, 0x03, 0, {{0, 32, IO}, {1, 4 * KiB, MEM32}, {4, 16 * KiB, PREF64}}},
    {0x00, 0x04, 0, {{0, 16 * KiB, MEM64}}},

    bridge(0x00, 0x06, 0, 0x01, 0x01, WIN_IO | WIN_MEM, bridge_io::io16, {0, 4 * KiB, MEM32}),
    bridge(0x00, 0x06, 1, 0x02, 0x02, WIN_MEM, bridge_io::io16, {0, 4 * KiB, MEM32}),
    bridge(0x00, 0x06, 2, 0x03, 0x04, WIN_IO | WIN_MEM | WIN_PREF, bridge_io::io16,
           {0, 4 * KiB, MEM32}),
    bridge(0x00, 0x06, 3, 0x05, 0x05, 0, bridge_io::io16, {0, 4 * KiB, MEM32}),

    {0x00, 0x1f, 0},
    {0x00, 0x1f, 2, {{4, 32, IO}, {5, 4 * KiB, MEM32}}},
    {0x00, 0x1f, 3, {{4, 64, IO}}},

    {0x01, 0x00, 0, {{0, 128 * KiB, MEM32}, {1, 128 * KiB, MEM32}, {2, 32, IO},
                     {3, 16 * KiB, MEM64}}},
    {0x02, 0x00, 0, {{0, 16 * KiB, MEM64}}},

    bridge(0x03, 0x00, 0, 0x04, 0x04, WIN_IO | WIN_MEM | WIN_PREF, bridge_io::io16,
           {0, 256, MEM64}),
    {0x04, 0x01, 0, {{0, 128 * KiB, MEM32}, {1, 64, IO}}},
    {0x04, 0x02, 0, {{0, 32, IO}, {1, 4 * KiB, MEM32}, {4, 16 * KiB, PREF64}}},
};

/* QEMU -machine pc -m 512M (i440FX) */
static constexpr topo_host_window qemu_piix4_windows[] = {
    {0x1000, 0x1000, 0xf000, PCI_ROOT_RSRC_IO},
    {0x20000000, 0x20000000, 0xdec00000, PCI_ROOT_RSRC_MEM},
    {0x100000000, 0x100000000, 2 * GiB, PCI_ROOT_RSRC_MEM64},
};

static constexpr topo_function qemu_piix4[] = {
    {0x00, 0x00, 0},

    {0x00, 0x01, 0},
    {0x00, 0x01, 1, {{4, 16, IO}}},
    {0x00, 0x01, 2, {{4, 32, IO}}},
    {0x00, 0x01, 3},

    {0x00, 0x02, 0, {{0, 16 * MiB, PREF32}, {2, 4 * KiB, MEM32}}},
    {0x00, 0x03, 0, {{0, 128 * KiB, MEM32}, {1, 64, IO}}},
    {0x00, 0x04, 0, {{0, 32, IO}, {1, 4 * KiB, MEM32}, {4, 16 * KiB, PREF64}}},

    bridge(0x00, 0x05, 0, 0x01, 0x02, WIN_IO | WIN_MEM | WIN_PREF, bridge_io::io16,
           {0, 256, MEM64}),

    {0x00, 0x06, 0, {{0, 256, IO}, {1, 1 * KiB, MEM32}, {2, 8 * KiB, MEM32}}},

    {0x01, 0x01, 0, {{0, 128 * KiB, MEM32}, {1, 64, IO}}},
    bridge(0x01, 0x02, 0, 0x02, 0x02, WIN_IO | WIN_MEM | WIN_PREF, bridge_io::io16,
           {0, 256, MEM64}),
    {0x02, 0x01, 0, {{0, 32, IO}, {1, 4 * KiB, MEM32}, {4, 16 * KiB, PREF64}}},
    {0x02, 0x02, 0, {{0, 16 * KiB, MEM64}}},
};

/* clang-format on */

TEST(pci_topology, rpi5_external)
{
    topology topo{rpi5_ext_windows, rpi5_ext};
    topo.probe_and_check();
}

TEST(pci_topology, rpi5_rp1)
{
    topology topo{rpi5_rp1_windows, rpi5_rp1};
    topo.probe_and_check();
}

TEST(pci_topology, am5_desktop)
{
    topology topo{am5_desktop_windows, am5_desktop};
    topo.probe_and_check();
}

TEST(pci_topology, qemu_q35)
{
    topology topo{qemu_q35_windows, qemu_q35};
    topo.probe_and_check();
}

TEST(pci_topology, qemu_piix4)
{
    topology topo{qemu_piix4_windows, qemu_piix4};
    topo.probe_and_check();
}
