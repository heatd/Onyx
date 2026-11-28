/*
 * Copyright (c) 2017 - 2026 Pedro Falcato
 * This file is part of Onyx, and is released under the terms of the GPLv2 License
 * check LICENSE at the root directory for more information
 *
 * SPDX-License-Identifier: GPL-2.0-only
 */

#ifndef _ONYX_NET_NETIF_H
#define _ONYX_NET_NETIF_H

#include <stdint.h>

#include <onyx/spinlock.h>
#include <onyx/vfs.h>
struct netif;
#ifdef __cplusplus
#include <onyx/net/dll.h>
#include <onyx/vector.h>
#endif

#include <onyx/rculist.h>

#include <linux/workqueue.h>
#undef clamp
#include <uapi/if_addr.h>
#include <uapi/netinet.h>
#include <uapi/socket.h>

#define NETIF_LINKUP                (1 << 0)
#define NETIF_SUPPORTS_CSUM_OFFLOAD (1 << 1)
#define NETIF_SUPPORTS_TSO4         (1 << 3)
#define NETIF_SUPPORTS_TSO6         (1 << 4)
#define NETIF_SUPPORTS_UFO          (1 << 5)
#define NETIF_LOOPBACK              (1 << 5)
#define NETIF_HAS_RX_AVAILABLE      (1 << 6)
#define NETIF_DOING_RX_POLL         (1 << 7)
#define NETIF_SCHEDULED             (1 << 8)

struct packetbuf;

struct netif_inet_addr
{
    in_addr_t addr;
    in_addr_t broadcast;
    u8 prefix_len;
    u8 ifa_flags;
    u8 ifa_scope;
    struct ifa_cacheinfo cacheinfo;
    struct list_head node;
    struct rcu_head rcu;
};

struct netif_inet6_addr
{
    struct in6_addr address;
    uint16_t flags;
    uint8_t prefix_len;
    struct list_head list_node;
};

#ifndef IF_INET6_DEFINED

struct if_inet6_addr
{
    struct in6_addr address;
    uint16_t flags;
    uint8_t prefix_len;
};

#define INET6_ADDR_LOCAL  (1 << 0)
#define INET6_ADDR_GLOBAL (1 << 1)
#define INET6_ADDR_HOST   (1 << 2)
#define INET6_ADDR_SITE   (1 << 3)

#define IF_INET6_DEFINED

#endif

#define INET6_ADDR_DEFINED_MASK (INET6_ADDR_LOCAL | INET6_ADDR_GLOBAL | INET6_ADDR_HOST)

void net_link_status_notify(struct work_struct *work);

struct netif
{
    const char *name;
    struct file *device_file;
    void *priv;

    uint32_t if_id;

    unsigned int flags;
    unsigned int mtu;
    unsigned int tx_queue_len;
    unsigned char mac_address[6];

    struct rwslock inet6_addr_list_lock;
    struct list_head inet6_addr_list;
    struct list_head inet_addr_list;

    int (*sendpacket)(struct packetbuf *buf, struct netif *nif);
    int (*poll_rx)(struct netif *nif);
    void (*rx_end)(struct netif *nif);

    struct list_head list_node;
    struct list_head rx_queue_node;
#ifdef __cplusplus
    data_link_layer_ops *dll_ops;
#else
    void *__dll_ops;
#endif
    struct work_struct link_status_work;

#ifdef __cplusplus
    netif()
        : name{}, device_file{}, priv{}, if_id{}, flags{}, mtu{}, mac_address{},
          inet6_addr_list_lock{}, inet6_addr_list{}, sendpacket{}, poll_rx{}, rx_end{}, list_node{},
          rx_queue_node{}, dll_ops{}
    {
        INIT_LIST_HEAD(&inet_addr_list);
        INIT_LIST_HEAD(&inet6_addr_list);
        INIT_WORK(&link_status_work, net_link_status_notify);
    }
#endif
};

#ifdef __cplusplus

struct inet_sock_address;

struct socket_id
{
    int protocol;
    int domain;
    const struct inet_sock_address &src_addr;
    const struct inet_sock_address &dst_addr;

    socket_id(int proto, int domain, const inet_sock_address &s, const inet_sock_address &d)
        : protocol{proto}, domain{domain}, src_addr{s}, dst_addr{d}
    {
    }
};

struct socket;
struct inet_socket;

#define GET_SOCKET_UNLOCKED        (1 << 0)
#define GET_SOCKET_DSTADDR_VALID   (1 << 1)
#define GET_SOCKET_CHECK_EXISTENCE (1 << 2)

#define ADD_SOCKET_UNLOCKED    (1 << 0)
#define REMOVE_SOCKET_UNLOCKED (1 << 0)

int netif_add_v6_address(netif *nif, const if_inet6_addr &addr_);
in6_addr netif_get_v6_address(netif *nif, uint16_t flags);
int netif_remove_v6_address(netif *nif, const in6_addr &addr);
bool netif_find_v6_address(netif *nif, const in6_addr &addr);
cul::vector<netif *> &netif_lock_and_get_list(void);
void netif_unlock_list(void);
struct netif *netif_get_from_addr(const inet_sock_address &s, int domain);
#endif

__BEGIN_CDECLS

struct netif_inet_addr *netif_find_inet_addr(struct netif *netif, in_addr_t in_addr);
void netif_register_if(struct netif *netif);
int netif_unregister_if(struct netif *netif);
struct netif *netif_choose(void);
struct netif *netif_from_if(uint32_t oif);
struct netif *netif_from_name(const char *name);
int netif_do_rx(void);
void netif_signal_rx(struct netif *nif);
int netif_process_pbuf(struct netif *nif, struct packetbuf *buf);
int netif_send_packet(struct netif *netif, struct packetbuf *buf);
void netif_register_loopback_route6(struct netif *netif);
int netif_add_inet(in_addr_t in_addr, in_addr_t mask, struct netif *netif);
in_addr_t netif_primary_inet_addr(struct netif *netif);
__END_CDECLS

#endif
