/*
 * Copyright (c) 2017 - 2026 Pedro Falcato
 * This file is part of Onyx, and is released under the terms of the GPLv2 License
 * check LICENSE at the root directory for more information
 *
 * SPDX-License-Identifier: GPL-2.0-only
 */
#include <assert.h>
#include <errno.h>
#include <net/if.h>
#include <net/if_arp.h>

#include <onyx/bits.h>
#include <onyx/byteswap.h>
#include <onyx/dev.h>
#include <onyx/init.h>
#include <onyx/mutex.h>
#include <onyx/net/ip.h>
#include <onyx/net/netif.h>
#include <onyx/net/netkernel.h>
#include <onyx/net/rtnetlink.h>
#include <onyx/softirq.h>
#include <onyx/spinlock.h>
#include <onyx/vector.h>

#include <linux/lockdep.h>
#include <uapi/ioctls.h>

static DECLARE_MUTEX(__rtnl_lock);
static DEFINE_SPINLOCK(netif_list_lock);
cul::vector<netif *> netif_list;

void rtnl_lock(void)
{
    mutex_lock(&__rtnl_lock);
}

void rtnl_unlock(void)
{
    mutex_unlock(&__rtnl_lock);
}

int netif_add_inet(in_addr_t in_addr, in_addr_t mask, struct netif *netif)
{
    struct netif_inet_addr *addr;
    struct inet4_route route;

    lockdep_assert_held(&__rtnl_lock);
    addr = (struct netif_inet_addr *) kmalloc(sizeof(*addr), GFP_KERNEL);
    if (!addr)
        return -ENOMEM;

    addr->addr = in_addr;
    addr->broadcast = in_addr | ~mask;
    addr->cacheinfo = {};
    addr->ifa_flags = 0;
    addr->ifa_scope = 254;
    addr->prefix_len = count_bits(mask);
    list_add_tail_rcu(&addr->node, &netif->inet_addr_list);

    route.mask = mask;
    route.dest = in_addr;
    route.dest &= route.mask;
    route.gateway = 0;
    route.nif = netif;
    route.metric = 1000;
    route.flags = INET4_ROUTE_FLAG_SCOPE_LOCAL;
    assert(ip::v4::add_route(route) == true);
    return 0;
}

static unsigned int netif_ioctl(int request, void *argp, struct file *f)
{
    auto netif = static_cast<struct netif *>(f->f_ino->i_helper);
    int err;

    assert(netif != nullptr);

    switch (request)
    {
        case SIOSETINET4: {
            struct if_config_inet *c = static_cast<if_config_inet *>(argp);

            struct if_config_inet i;
            if (copy_from_user(&i, c, sizeof(struct if_config_inet)) < 0)
                return -EFAULT;
            rtnl_lock();
            err = netif_add_inet(i.address.s_addr, i.subnet.s_addr, netif);
            rtnl_unlock();
            return err;
        }
        case SIOGETINET4: {
            struct if_config_inet *c = static_cast<if_config_inet *>(argp);
            in_addr_t local = netif_primary_inet_addr(netif);
            if (copy_to_user(&c->address, &local, sizeof(struct in_addr)) < 0)
                return -EFAULT;
            return 0;
        }
        case SIOADDINET6ADDR: {
            if_inet6_addr *c = static_cast<if_inet6_addr *>(argp);

            if_inet6_addr addr;

            if (copy_from_user(&addr, c, sizeof(*c)) < 0)
                return -EFAULT;

            return netif_add_v6_address(netif, addr);
        }
        case SIOGETINET6: {
            return -ENOSYS;
#if 0
			struct if_config_inet6 *c = static_cast<if_config_inet6 *>(argp);
			auto local = &netif->local_ip;
			auto router = &netif->router_ip;
			if(copy_to_user(&c->address, &local->sin_addr, sizeof(struct in6_addr)) < 0)
				return -EFAULT;
			if(copy_to_user(&c->router, &router->sin_addr, sizeof(struct in6_addr)) < 0)
				return -EFAULT;
			return 0;
#endif
        }
        case SIOGETMAC: {
            if (copy_to_user(argp, &netif->mac_address, 6) < 0)
                return -EFAULT;
            return 0;
        }

        case SIOGETINDEX: {
            if (copy_to_user(argp, &netif->if_id, sizeof(netif->if_id)) < 0)
                return -EFAULT;
            return 0;
        }
    }

    return -ENOTTY;
}

atomic<uint32_t> next_if = 1;

const struct file_ops netif_fops = {.ioctl = netif_ioctl};

void netif_register_loopback_route6(struct netif *netif)
{
    struct inet6_route route;

    route.mask.s6_addr32[0] = route.mask.s6_addr32[1] = route.mask.s6_addr32[2] =
        route.mask.s6_addr32[3] = ~0;
    route.dest = IN6ADDR_LOOPBACK_INIT;

    route.gateway = IN6ADDR_ANY_INIT;
    route.nif = netif;
    route.metric = 1000;
    route.flags = INET4_ROUTE_FLAG_SCOPE_LOCAL;

    assert(ip::v6::add_route(route) == true);
}

void netif_register_if(struct netif *netif)
{
    INIT_LIST_HEAD(&netif->inet6_addr_list);

    auto ex = dev_register_chardevs(0, 1, 0, &netif_fops, netif->name);
    if (ex.has_error())
        panic("netif_register_if failed");

    auto cdev = ex.value();
    cdev->private_ = netif;
    cdev->show(0660);

    netif->if_id = next_if++;

    spin_lock(&netif_list_lock);

    assert(netif_list.push_back(netif) != false);

    spin_unlock(&netif_list_lock);
}

int netif_unregister_if(struct netif *netif)
{
    scoped_lock g{netif_list_lock};

    list_remove(&netif->list_node);

    return 0;
}

struct netif *netif_choose(void)
{
    /* TODO: Netif refcounting would be bery noice */
    scoped_lock g{netif_list_lock};

    for (auto n : netif_list)
    {
        if (n->flags & NETIF_LINKUP && !(n->flags & NETIF_LOOPBACK))
        {
            return n;
        }
    }

    return NULL;
}

netif *netif_from_if(uint32_t oif)
{
    if (!oif)
        return nullptr;

    scoped_lock g{netif_list_lock};

    for (auto &c : netif_list)
    {
        if (c->if_id == oif)
            return c;
    }

    return nullptr;
}

struct netif_inet_addr *netif_find_inet_addr(struct netif *netif, in_addr_t in_addr)
{
    struct netif_inet_addr *addr;

    list_for_each_entry_rcu (addr, &netif->inet_addr_list, node)
    {
        if (addr->addr == in_addr)
            return addr;
    }

    return NULL;
}

in_addr_t netif_primary_inet_addr(struct netif *netif)
{
    struct netif_inet_addr *addr;
    in_addr_t ret = 0;

    rcu_read_lock();
    addr = list_first_or_null_rcu(&netif->inet_addr_list, struct netif_inet_addr, node);
    if (likely(addr))
        ret = addr->addr;
    rcu_read_unlock();
    return ret;
}

netif *netif_get_from_addr(const inet_sock_address &s, int domain)
{
    scoped_lock g{netif_list_lock};

    rcu_read_lock();
    for (auto n : netif_list)
    {
        if ((domain == AF_INET && netif_find_inet_addr(n, s.in4.s_addr)) ||
            (domain == AF_INET6 && netif_find_v6_address(n, s.in6)))
        {
            rcu_read_unlock();
            return n;
        }
    }

    rcu_read_unlock();
    return nullptr;
}

cul::vector<netif *> &netif_lock_and_get_list(void)
{
    spin_lock(&netif_list_lock);

    return netif_list;
}

void netif_unlock_list(void)
{
    spin_unlock(&netif_list_lock);
}

int netif_send_packet(netif *netif, packetbuf *buf)
{
    assert(netif != nullptr);
    if (netif->sendpacket)
        return netif->sendpacket(buf, netif);
    return -ENODEV;
}

netif *netif_from_name(const char *name)
{
    scoped_lock g{netif_list_lock};

    // printk("trying to find %x\n", in->sin_addr.s_addr);

    for (auto n : netif_list)
    {
        // printk("local %x\n", n->local_ip.sin_addr.s_addr);
        if (!strcmp(n->name, name))
        {
            return n;
        }
    }

    return nullptr;
}

struct rx_queue_percpu
{
    struct list_head to_rx_list;
    struct spinlock lock;
};

PER_CPU_VAR(rx_queue_percpu rx_queue) = {
    .lock = __SPIN_LOCK_UNLOCKED(rx_queue.lock),
};

static void init_rx_queues(unsigned int cpu)
{
    auto q = get_per_cpu_ptr_any(rx_queue, cpu);
    spinlock_init(&q->lock);
    INIT_LIST_HEAD(&q->to_rx_list);
}

INIT_LEVEL_CORE_PERCPU_CTOR(init_rx_queues);

void netif_signal_rx(netif *nif)
{
    unsigned int flags =
        __atomic_fetch_or(&nif->flags, NETIF_HAS_RX_AVAILABLE | NETIF_SCHEDULED, __ATOMIC_SEQ_CST);
    if (flags & NETIF_SCHEDULED)
        return;

    auto queue = get_per_cpu_ptr(rx_queue);

    unsigned long cpu_flags = spin_lock_irqsave(&queue->lock);
    list_add_tail(&nif->rx_queue_node, &queue->to_rx_list);
    spin_unlock_irqrestore(&queue->lock, cpu_flags);
    softirq_raise(softirq_vector::SOFTIRQ_VECTOR_NETRX);
}

void netif_do_rxpoll(netif *nif)
{
    unsigned int desired;
    atomic_or_relaxed(nif->flags, NETIF_DOING_RX_POLL);

    do
    {
    retry:
        atomic_and_relaxed(nif->flags, ~NETIF_HAS_RX_AVAILABLE);
        nif->poll_rx(nif);
        desired = READ_ONCE(nif->flags);
        if (desired & NETIF_HAS_RX_AVAILABLE)
            goto retry;
        nif->rx_end(nif);
    } while (cmpxchg(&nif->flags, desired, desired & ~NETIF_DOING_RX_POLL) != desired);
}

int netif_do_rx()
{
    auto queue = get_per_cpu_ptr(rx_queue);

    unsigned long flags = spin_lock_irqsave(&queue->lock);
    while (!list_is_empty(&queue->to_rx_list))
    {
        struct netif *nif = list_first_entry(&queue->to_rx_list, struct netif, rx_queue_node);
        list_remove(&nif->rx_queue_node);
        atomic_and_relaxed(nif->flags, ~NETIF_SCHEDULED);
        spin_unlock_irqrestore(&queue->lock, flags);
        netif_do_rxpoll(nif);
        flags = spin_lock_irqsave(&queue->lock);
    }

    spin_unlock_irqrestore(&queue->lock, flags);

    return 0;
}

int netif_process_pbuf(netif *nif, packetbuf *buf)
{
    return nif->dll_ops->rx_packet(nif, buf);
}

int netif_add_v6_address(netif *nif, const if_inet6_addr &addr_)
{
    if (addr_.flags & ~INET6_ADDR_DEFINED_MASK)
        return -EINVAL;

    auto addr = new netif_inet6_addr;
    if (!addr)
        return -ENOMEM;

    addr->address = addr_.address;
    addr->flags = addr_.flags;
    addr->prefix_len = addr_.prefix_len;

    scoped_rwslock<rw_lock::write> g{nif->inet6_addr_list_lock};

    list_add_tail(&addr->list_node, &nif->inet6_addr_list);

    return 0;
}

in6_addr netif_get_v6_address(netif *nif, uint16_t flags)
{
    scoped_rwslock<rw_lock::read> g{nif->inet6_addr_list_lock};

    list_for_every (&nif->inet6_addr_list)
    {
        const netif_inet6_addr *addr = container_of(l, netif_inet6_addr, list_node);

        if (addr->flags & flags)
        {
            return addr->address;
        }
    }

    return {};
}

int netif_remove_v6_address(netif *nif, const in6_addr &addr)
{
    scoped_rwslock<rw_lock::read> g{nif->inet6_addr_list_lock};

    list_for_every (&nif->inet6_addr_list)
    {
        netif_inet6_addr *a = container_of(l, netif_inet6_addr, list_node);

        if (a->address == addr)
        {
            list_remove(&a->list_node);
            return 0;
        }
    }

    return -ENOENT;
}

bool netif_find_v6_address(netif *nif, const in6_addr &addr)
{
    scoped_rwslock<rw_lock::read> g{nif->inet6_addr_list_lock};

    list_for_every (&nif->inet6_addr_list)
    {
        netif_inet6_addr *a = container_of(l, netif_inet6_addr, list_node);

        if (a->address == addr)
        {
            return true;
        }
    }

    return false;
}

class netif_table_nk : public netkernel::netkernel_object
{
public:
    netif_table_nk() : netkernel::netkernel_object{"netif_table"}
    {
    }
    expected<netkernel_hdr *, int> serve_request(netkernel_hdr *hdr) override
    {
        if (hdr->msg_type != NETKERNEL_MSG_NETIF_GET_NETIFS)
            return unexpected<int>{-ENXIO};

        cul::vector<netkernel_nif_interface> interface_response;
        const auto &interfaces = netif_lock_and_get_list();

        for (const auto &nif : interfaces)
        {
            netkernel_nif_interface i;
            i.if_index = nif->if_id;
            strcpy(i.if_name, nif->name);
            i.if_mtu = nif->mtu;
            i.if_flags = 0;

            if (nif->flags & NETIF_LINKUP)
                i.if_flags |= IFF_UP;
            if (nif->flags & NETIF_LOOPBACK)
                i.if_flags |= IFF_LOOPBACK;

            // We're only supporting loopback and ethernet for now
            if (nif->flags & NETIF_LOOPBACK)
            {
                i.if_hwaddr.sa_family = ARPHRD_LOOPBACK;
                i.if_brdaddr.sa_family = ARPHRD_LOOPBACK;
            }
            else
            {
                i.if_hwaddr.sa_family = ARPHRD_ETHER;
                i.if_brdaddr.sa_family = ARPHRD_ETHER;
            }

            for (int j = 0; j < 6; j++)
            {
                i.if_hwaddr.sa_data[j] = nif->mac_address[j];
            }

            for (int j = 0; j < 6; j++)
            {
                // TODO: Support other broadcast addresses?
                i.if_brdaddr.sa_data[j] = 0xff;
            }

            if (!interface_response.push_back(i))
            {
                netif_unlock_list();
                return unexpected<int>{-ENOMEM};
            }
        }

        netif_unlock_list();

        auto buf_size = sizeof(netkernel_get_nifs_response) +
                        interface_response.size() * sizeof(netkernel_nif_interface);
        netkernel_get_nifs_response *header = (netkernel_get_nifs_response *) malloc(buf_size);
        if (!header)
            return unexpected<int>{-ENOMEM};

        header->nr_ifs = interface_response.size();
        memcpy(header + 1, interface_response.begin(),
               interface_response.size() * sizeof(netkernel_nif_interface));

        header->hdr.msg_type = NETKERNEL_MSG_NETIF_GET_NETIFS;
        header->hdr.flags = 0;
        header->hdr.size = buf_size;

        return &header->hdr;
    }
};

static int netif_dump_if(struct packetbuf *pbf, struct netif *iff, pid_t pid, u32 seq)
{
    struct ifinfomsg *msg;
    struct nlmsghdr *nlh;
    static const struct rtnl_link_stats fake_stats = {0};
    static const u8 brdcast[6] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
    int err;

    nlh = nl_put(pbf, pid, seq, RTM_NEWLINK, NLM_F_MULTI, sizeof(*msg));
    if (!nlh)
        return -EMSGSIZE;

    msg = (struct ifinfomsg *) NLMSG_DATA(nlh);
    msg->ifi_family = AF_UNSPEC;
    msg->ifi_change = 0xffffffff;
    msg->ifi_index = iff->if_id;
    msg->ifi_type = iff->flags & NETIF_LOOPBACK ? ARPHRD_LOOPBACK : ARPHRD_ETHER;
    msg->ifi_flags = 0;

    if (iff->flags & NETIF_LINKUP)
        msg->ifi_flags |= IFF_UP | IFF_RUNNING;
    if (iff->flags & NETIF_LOOPBACK)
        msg->ifi_flags |= IFF_LOOPBACK;

    err = nla_put_str(pbf, IFLA_IFNAME, iff->name);
    if (err)
        return err;

    if (nla_put(pbf, IFLA_ADDRESS, 6, iff->mac_address) ||
        nla_put(pbf, IFLA_BROADCAST, 6, brdcast) || nla_put_u32(pbf, IFLA_MTU, iff->mtu) ||
        nla_put(pbf, IFLA_STATS, sizeof(fake_stats), &fake_stats) ||
        nla_put_u32(pbf, IFLA_TXQLEN, iff->tx_queue_len))
        return -EMSGSIZE;
    nlh->nlmsg_len = pbf->tail - (unsigned char *) nlh;
    return 0;
}

static int netif_getlink(struct netlink_sock *nlsk, struct packetbuf *pbf, struct nlmsghdr *nlh,
                         struct rtgenmsg *rth)
{
    int err = 0;

    spin_lock(&netif_list_lock);

    for (auto &nif : netif_list)
    {
        err = netif_dump_if(pbf, nif, nlsk->pid, nlh->nlmsg_seq);
        if (err)
            break;
    }

    spin_unlock(&netif_list_lock);
    return err || nl_done(pbf, nlsk->pid, nlh->nlmsg_seq, 0);
}

static int dump_v4_addr(struct packetbuf *pbf, struct netif *iff, pid_t pid, u32 seq,
                        struct netif_inet_addr *addr)
{
    struct ifaddrmsg *msg;
    struct nlmsghdr *nlh;
    int err;

    nlh = nl_put(pbf, pid, seq, RTM_NEWADDR, NLM_F_MULTI, sizeof(*msg));
    if (!nlh)
        return -EMSGSIZE;

    msg = (struct ifaddrmsg *) NLMSG_DATA(nlh);
    msg->ifa_family = AF_INET;
    msg->ifa_flags = IFA_F_PERMANENT;
    msg->ifa_scope = 0;
    msg->ifa_prefixlen = addr->prefix_len;
    msg->ifa_index = iff->if_id;

    err = nla_put_str(pbf, IFA_LABEL, iff->name);
    if (err)
        return err;

    if (nla_put_u32(pbf, IFA_ADDRESS, addr->addr))
        return -EMSGSIZE;
    nlh->nlmsg_len = pbf->tail - (unsigned char *) nlh;
    return 0;
}

static int dump_v6_addr(struct packetbuf *pbf, struct netif *iff, pid_t pid, u32 seq,
                        struct netif_inet6_addr *addr)
{
    struct ifaddrmsg *msg;
    struct nlmsghdr *nlh;
    int err;

    nlh = nl_put(pbf, pid, seq, RTM_NEWADDR, NLM_F_MULTI, sizeof(*msg));
    if (!nlh)
        return -EMSGSIZE;

    msg = (struct ifaddrmsg *) NLMSG_DATA(nlh);
    msg->ifa_family = AF_INET6;
    msg->ifa_flags = IFA_F_PERMANENT;
    msg->ifa_scope = 0;

    /* TODO: Seems hardcoded? */
    if (addr->flags & INET6_ADDR_LOCAL)
        msg->ifa_scope = 2;
    else if (addr->flags & INET6_ADDR_GLOBAL)
        msg->ifa_scope = 0xe;
    else if (addr->flags & INET6_ADDR_HOST)
        msg->ifa_scope = RT_SCOPE_HOST;

    msg->ifa_prefixlen = addr->prefix_len;
    msg->ifa_index = iff->if_id;

    err = nla_put_str(pbf, IFA_LABEL, iff->name);
    if (err)
        return err;

    if (nla_put(pbf, IFA_ADDRESS, 16, &addr->address))
        return -EMSGSIZE;
    nlh->nlmsg_len = pbf->tail - (unsigned char *) nlh;
    return 0;
}

static int netif_dump_ifaddr(struct packetbuf *pbf, struct netif *iff, pid_t pid, u32 seq,
                             int family)
{
    struct netif_inet_addr *addr;
    int err;

    if (family == AF_INET || family == AF_UNSPEC)
    {
        list_for_each_entry (addr, &iff->inet_addr_list, node)
        {

            err = dump_v4_addr(pbf, iff, pid, seq, addr);
            if (err)
                return -EMSGSIZE;
        }
    }

    if (family == AF_INET6 || family == AF_UNSPEC)
    {
        struct netif_inet6_addr *addr;
        scoped_rwslock<rw_lock::read> g{iff->inet6_addr_list_lock};

        list_for_each_entry (addr, &iff->inet6_addr_list, list_node)
        {
            err = dump_v6_addr(pbf, iff, pid, seq, addr);
            if (err)
                return -EMSGSIZE;
        }
    }

    return 0;
}

static int netif_getaddr(struct netlink_sock *nlsk, struct packetbuf *pbf, struct nlmsghdr *nlh,
                         struct rtgenmsg *rth)
{
    int err = 0;

    rtnl_lock();
    spin_lock(&netif_list_lock);

    for (auto &nif : netif_list)
    {
        err = netif_dump_ifaddr(pbf, nif, nlsk->pid, nlh->nlmsg_seq, rth->rtgen_family);
        if (err)
            break;
    }

    spin_unlock(&netif_list_lock);
    rtnl_unlock();
    return err || nl_done(pbf, nlsk->pid, nlh->nlmsg_seq, 0);
}

static int netif_getroute(struct netlink_sock *nlsk, struct packetbuf *pbf, struct nlmsghdr *nlh,
                          struct rtgenmsg *rth)
{
    int err;

    rtnl_lock();
    err = -EINVAL;
    if (rth->rtgen_family != AF_UNSPEC && rth->rtgen_family != AF_INET &&
        rth->rtgen_family != AF_INET6)
        goto out;

    err = inet_getroute(nlsk, pbf, nlh, rth);
out:
    rtnl_unlock();
    return err || nl_done(pbf, nlsk->pid, nlh->nlmsg_seq, 0);
}

static int netif_getneigh(struct netlink_sock *nlsk, struct packetbuf *pbf, struct nlmsghdr *nlh,
                          struct rtgenmsg *rth)
{
    int err;

    rtnl_lock();
    err = -EINVAL;
    if (rth->rtgen_family != AF_UNSPEC && rth->rtgen_family != AF_INET &&
        rth->rtgen_family != AF_INET6)
        goto out;

    err = do_getneigh(nlsk, pbf, nlh, rth);
out:
    rtnl_unlock();
    return err || nl_done(pbf, nlsk->pid, nlh->nlmsg_seq, 0);
}

static int do_rtm_newaddr(struct netlink_sock *nlsk, struct packetbuf *pbf, struct nlmsghdr *nlh,
                          struct rtgenmsg *rth)
{
    return -EOPNOTSUPP;
}

extern "C" int ipv4_newroute(struct netlink_sock *nlsk, struct packetbuf *pbf,
                             struct nlmsghdr *nlh_, struct rtgenmsg *rth);

static int do_rtm_newroute(struct netlink_sock *nlsk, struct packetbuf *pbf, struct nlmsghdr *nlh,
                           struct rtgenmsg *rth)
{
    int err;
    rtnl_lock();

    err = -EINVAL;
    if (rth->rtgen_family != AF_INET)
        goto out;
    err = ipv4_newroute(nlsk, pbf, nlh, rth);
out:
    rtnl_unlock();
    return err;
}

void net_link_status_notify(struct work_struct *work)
{
    struct netif *netif = container_of(work, struct netif, link_status_work);
    struct packetbuf *pbf;
    int err = 0;

    rtnl_lock();
    pbf = rtnl_start_broadcast(RTNLGRP_LINK);
    err = netif_dump_if(pbf, netif, 0, 0);
    if (err)
    {
        pbf_free(pbf);
        goto out;
    }
    rtnl_end_broadcast(pbf, RTNLGRP_LINK);
out:
    rtnl_unlock();
}

void netif_init_netkernel()
{
    auto root = netkernel::open({"", 0});
    auto nif_member = make_shared<netkernel::netkernel_object>("netif");

    assert(nif_member != nullptr);
    nif_member->set_flags(NETKERNEL_OBJECT_PATH_ELEMENT);
    assert(root->add_child(nif_member) == true);
    auto nt = make_shared<netif_table_nk>();
    assert(nt != nullptr);
    auto generic_nt = cast<netkernel::netkernel_object, netif_table_nk>(nt);
    assert(nif_member->add_child(generic_nt));
    rtnl_register(RTM_GETLINK, netif_getlink);
    rtnl_register(RTM_GETADDR, netif_getaddr);
    rtnl_register(RTM_NEWADDR, do_rtm_newaddr);
    rtnl_register(RTM_NEWROUTE, do_rtm_newroute);
    rtnl_register(RTM_GETROUTE, netif_getroute);
    rtnl_register(RTM_GETNEIGH, netif_getneigh);
}

INIT_LEVEL_CORE_KERNEL_ENTRY(netif_init_netkernel);
