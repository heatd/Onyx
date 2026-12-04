/*
 * Copyright (c) 2020 - 2026 Pedro Falcato
 * This file is part of Onyx, and is released under the terms of the GPLv2 License
 * check LICENSE at the root directory for more information
 *
 * SPDX-License-Identifier: GPL-2.0-only
 */
#include <stdint.h>

#include <onyx/mm/slab.h>
#include <onyx/net/tcp.h>
#include <onyx/random.h>
#include <onyx/rculist.h>
#include <onyx/rcupdate.h>

#include <uapi/tcp.h>

/**
 * tcp_connreq locking/usage rules:
 * Each TCP connreq has 3 locks attached to it:
 *  tc_lock protects most of the state (but we'll see below how this works, in more depth).
 *  connreq_locks[idx] protects ->tc_hashtab_node
 *  tc_sock->socket_lock.lock_ (socket lock in BH mode) protects tc_list_node, and excludes against
 *   the listener dying.
 *
 * tc_lock usage rules:
 *  for a connreq to be used validly, we need to 1) grab the lock and 2) check for tc_dead.
 *  if ->tc_dead is set, the connreq is _not_ valid. do not do anything. It is probably pending a
 *  free.
 * connreq dropping rules:
 *  for a connreq to be dropped, we need to 1) "kill" the connreq, marking it for freeing.
 *  2) (try to) grab the parent socket and lock it.
 *  3) re-lock ->tc_lock under the parent BH lock
 *  4) re-check ->tc_sock. If it is different, we were dropped by the listening socket.
 *  5) under these two locks, with the connreq marked for freeing, remove the ->tc_list_node.
 * (relevant code: tcp_kill_connreq, tcp_drop_connreq, tcp_stop_listen)
 *
 * Note that, on the listening side, dropping these connreqs does ->tc_sock = NULL + remove
 * ->tc_list_node. When ->tc_sock is OK, and we are "dropping" a connreq, we get to do the honors of
 * taking it off the list. Otherwise, we only have to mark it as free (with kill_connreq). The
 * listening side did the list cleanup for us.
 * Also note: timer try-cancel is only safe because timers run under softirq context, and thus
 * excludes against the RCU freeing of the connreq while it is queued for execution in a timer.
 *
 * Locking ordering:
 * connreq_locks[]
 * conn->tc_sock->socket_lock.lock_
 *   conn->tc_lock
 */

struct list_head connreq_table[64];
static struct spinlock connreq_locks[64];

__init static void connreq_tab_init()
{
    for (int i = 0; i < 64; i++)
        INIT_LIST_HEAD(&connreq_table[i]);
}

static void tcp_add_to_synacks(struct tcp_connreq *conn)
{
    const socket_id id(IPPROTO_TCP, AF_INET, conn->tc_src, conn->tc_dst);
    u32 hash = inet_socket::make_hash_from_id(id);
    u32 idx = hash & (64 - 1);

    spin_lock(&connreq_locks[idx]);
    list_add_tail_rcu(&conn->tc_hashtab_node, &connreq_table[idx]);
    spin_unlock(&connreq_locks[idx]);
}

void tcp_remove_synack(struct tcp_connreq *conn)
{
    const socket_id id(IPPROTO_TCP, AF_INET, conn->tc_src, conn->tc_dst);
    u32 hash = inet_socket::make_hash_from_id(id);
    u32 idx = hash & (64 - 1);

    spin_lock(&connreq_locks[idx]);
    list_remove_rcu(&conn->tc_hashtab_node);
    spin_unlock(&connreq_locks[idx]);
}

__always_inline static struct tcp_connreq *__tcp_find_synacks(inet_sock_address &remote,
                                                              inet_sock_address &us, int domain)
{
    struct tcp_connreq *req = NULL;
    const socket_id id(IPPROTO_TCP, domain, us, remote);

    u32 hash = inet_socket::make_hash_from_id(id);
    u32 idx = hash & (64 - 1);

    rcu_read_lock();

    list_for_each_entry_rcu (req, &connreq_table[idx], tc_hashtab_node)
    {
        if (req->tc_domain != domain)
            continue;
        if (!req->tc_dst.equals(remote, domain == AF_INET) ||
            !req->tc_src.equals(us, domain == AF_INET))
            continue;
        spin_lock(&req->tc_lock);

        if (req->tc_dead)
        {
            spin_unlock(&req->tc_lock);
            continue;
        }

        goto out;
    }

    req = NULL;
out:
    rcu_read_unlock();
    return req;
}

static struct tcp_connreq *tcp4_find_synacks(in_addr_t src_ip, in_port_t src_port, in_addr_t dst_ip,
                                             in_port_t dst_port)
{
    const in_addr in = {src_ip};
    const in_addr out = {dst_ip};
    inet_sock_address remote{in, src_port};
    inet_sock_address us{out, dst_port};
    return __tcp_find_synacks(remote, us, AF_INET);
}

static struct tcp_connreq *tcp6_find_synacks(in6_addr &src_ip, in_port_t src_port, in6_addr &dst_ip,
                                             in_port_t dst_port, u32 scope)
{
    inet_sock_address remote{src_ip, src_port, scope};
    inet_sock_address us{dst_ip, dst_port, scope};
    return __tcp_find_synacks(remote, us, AF_INET6);
}

static void pbf_eat_head(struct packetbuf *pbf, unsigned int len)
{
    unsigned int head_len = pbf->tail - pbf->data, to_eat;
    struct page_iov *iov;

    if (head_len)
    {
        to_eat = min(head_len, len);
        pbf->data += to_eat;
        len -= to_eat;
    }

    if (!len)
        return;
    /* Eat the paged bits */
    for (unsigned long i = 1; i < PBF_PAGE_IOVS; i++)
    {
        iov = &pbf->page_vec[i];
        if (!iov->page)
            break;

        if (iov->length > 0)
        {
            to_eat = min(iov->length, len);
            iov->page_off += to_eat;
            iov->length -= to_eat;
            len -= to_eat;

            /* Empty? Shift everything back. */
            if (!iov->length)
            {
                page_unref(iov->page);
                for (unsigned int j = i + 1; j < PBF_PAGE_IOVS; j++)
                {
                    if (!pbf->page_vec[j].page)
                        break;
                    pbf->page_vec[j - 1] = pbf->page_vec[j];
                    pbf->page_vec[j].page = NULL;
                }
                i--;
                continue;
            }
        }
    }
}

static void tcp_eat_head(struct packetbuf *pbf, unsigned int len)
{
    if (len > 0 && pbf->tpi.syn)
    {
        pbf->tpi.syn = 0;
        pbf->tpi.seq_len--;
        len--;
    }

    if (!len)
        return;

    /* Note: FINs count as the last sequence of a segment, so we don't need to partial eat that. */
    pbf_eat_head(pbf, len);
    CHECK(pbf->tpi.seq_len > len);
    pbf->tpi.seq += len;
    pbf->tpi.seq_len -= len;
}

static u32 tcp_do_slow_start(struct tcp_socket *tp, u32 acked)
{
    u32 new_cwnd;

    /* Two notes here:
     * 1) We get @acked here so, with this information, we can properly handle stretch ACKs (ACKs
     * that handle more than 2 segments). Theoretically, TCP ABC (Appropriate byte count) would
     * solve this, but Linux does not implement this, I assume for some good reason.
     * 2) We have to return the number of non-acked segments, in case we get more acks than
     * ssthresh. In that case we want to handle things as if we are not in slow-start.
     */
    new_cwnd = min(tp->snd_cwnd + acked, tp->ssthresh);
    acked -= (new_cwnd - tp->snd_cwnd);
    tp->snd_cwnd = new_cwnd;
    return acked;
}

static void tcp_do_cong_avoid(struct tcp_socket *tp, u32 acked)
{
    u32 cwnd = tp->snd_cwnd;
    tp->snd_cwnd_ca += acked;

    if (unlikely(tp->snd_cwnd_ca >= cwnd))
    {
        /* We're over the credits, increment snd_cwnd by snd_cwnd units */
        tp->snd_cwnd += tp->snd_cwnd_ca / cwnd;
        tp->snd_cwnd_ca %= cwnd;
    }
}

static void tcp_cong_control_ack(struct tcp_socket *tp, u32 acked)
{
    if (tcp_in_slow_start(tp))
        acked = tcp_do_slow_start(tp, acked);
    tcp_do_cong_avoid(tp, acked);
}

void tcp_fast_retransmit(struct tcp_socket *tp);

static int tcp_ack(struct tcp_socket *sock, struct packetbuf *pbuf, struct tcp_header *tcphdr)
{
    u32 ack = tcphdr->ack_number;
    u32 seq = pbuf->tpi.seq;
    int err = 0;
    u32 acked = 0;
    u32 old_win;
    bool attempt_output = false;

    /* If the segment acks something not yet sent, send an ACK */
    if (after(ack, sock->snd_next))
    {
        tcp_send_ack(sock);
        return TCP_DROP_ACK_UNSENT;
    }

    old_win = sock->snd_wnd;
    /* If SND.UNA =< SEG.ACK =< SND.NXT, the send window should be updated. */
    if (!after(sock->snd_una, ack))
    {
        /* If (SND.WL1 < SEG.SEQ or (SND.WL1 = SEG.SEQ and SND.WL2 =< SEG.ACK)), set SND.WND <-
         * SEG.WND, set SND.WL1 <- SEG.SEQ, and set SND.WL2 <- SEG.ACK. -- RFC9293 */
        if (before(sock->snd_wl1, seq) || (sock->snd_wl1 == seq && !after(sock->snd_wl2, ack)))
        {
            sock->snd_wl1 = seq;
            sock->snd_wl2 = ack;
            sock->snd_wnd = (u32) ntohs(tcphdr->window_size) << sock->snd_wnd_shift;
            /* Attempt to transmit if the new window may allow for it */
            attempt_output = sock->snd_wnd > 0 && !list_is_empty(&sock->output_queue);
        }
    }

    /* If SND.UNA < SEG.ACK =< SND.NXT, then set SND.UNA <- SEG.ACK */
    if (!after(ack, sock->snd_una))
    {
        /* This is definitely a dup ack, now check for a "DUPLICATE ACKNOWLEDGMENT" as defined by
         * RFC5681. Note that seq_len == 0 implies !SYN and !FIN, as per TCP */
        if (!list_is_empty(&sock->on_wire_queue) && pbuf->tpi.seq_len == 0 &&
            sock->snd_una == ack && sock->snd_wnd == old_win)
        {
            sock->dupacks++;
            switch (sock->ca_state)
            {
                case TCP_CA_Open: {
                    if (sock->dupacks == 3 && after(ack, sock->high_seq))
                        tcp_fast_retransmit(sock);
                    break;
                }
                case TCP_CA_Recovery: {
                    /* For each additional duplicate ACK, cwnd must be incremented by SMSS */
                    sock->snd_cwnd++;
                    break;
                }
            }
        }

        err = TCP_DROP_ACK_DUP;
        goto out;
    }

    struct packetbuf *pbf, *next;
    list_for_each_entry_safe (pbf, next, &sock->on_wire_queue, list_node)
    {
        if (!before(pbf->tpi.seq, ack))
            break;

        if (pbf->tpi.fin)
        {
            /* We just got a FIN acked, move states */
            switch (sock->state)
            {
                case TCP_STATE_CLOSING:
                    tcp_time_wait(sock);
                    break;
                case TCP_STATE_FIN_WAIT_1:
                    tcp_set_state(sock, TCP_STATE_FIN_WAIT_2);
                    break;
                case TCP_STATE_LAST_ACK:
                    /* Soon moving to CLOSED */
                    break;
                default:
                    pr_warn("tcp: Received ACK to FIN on state %d?\n", sock->state);
                    break;
            }
        }

        if (after(pbf->tpi.seq + pbf->tpi.seq_len, ack))
            tcp_eat_head(pbf, ack - pbf->tpi.seq);
        else
        {
            list_remove(&pbf->list_node);
            sock->nr_on_wire--;
            pbf_put_ref(pbf);
            acked++;
        }
    }

    sock->snd_una = ack;
    sock->dupacks = 0;
    neigh_confirm_input(sock->route_cache.dst_hw);

    tcp_cong_control_ack(sock, acked);
    switch (sock->ca_state)
    {
        case TCP_CA_Recovery: {
            /* When the next ACK arrives that acknowledges previously unacknowledged data, a TCP
             * must set cwnd to ssthresh ("deflating" the window). */
            if (!before(sock->snd_una, sock->high_seq))
            {
                sock->snd_cwnd = sock->ssthresh;
                sock->ca_state = TCP_CA_Open;
            }
            break;
        }
        case TCP_CA_Loss: {
            /* Did we have everything we wanted to send ACKed? If so, go back to Open. */
            if (!before(sock->snd_una, sock->high_seq))
                sock->ca_state = TCP_CA_Open;
            if (after(sock->snd_una, sock->rtx_next))
                sock->rtx_next = sock->snd_una;
            if (acked > 0 && sock->nr_on_wire > 0)
            {
                /* We had a full ACK. Kick off transmission */
                tcp_kickoff_transmit(sock);
            }
            break;
        }
    }
    tcp_rtx_handle_ack(sock);
out:
    /* cwnd might have grown, attempt output. */
    attempt_output |= (sock->snd_cwnd > sock->nr_on_wire);
    if (attempt_output)
        tcp_output(sock);
    return err;
}

struct tcp_option
{
    u8 type;
    u8 len;
};

struct tcp_option_iter
{
    struct packetbuf *pbf;
    u16 options_len;
};

static __always_inline struct tcp_option *tcp_options_next(struct tcp_option_iter *iter)
{
    u8 *opt, len;

next:
    /* Found the end! */
    if (!iter->options_len)
        return NULL;

    opt = (u8 *) pbf_pull(iter->pbf, 1);
    if (WARN_ON_ONCE(!opt))
        goto badmsg;

    if (*opt == TCP_OPTION_NOP)
    {
        iter->options_len--;
        goto next;
    }

    if (*opt == TCP_OPTION_END_OF_OPTIONS)
    {
        /* RFC9293: This might not coincide with the end of the TCP header according to the Data
         * Offset field */
        iter->options_len--;
        /* Note: if parsing is correct, there should be enough pbf length for the whole options
         * field. This WARN (and the above) should not fire. */
        WARN_ON_ONCE(!pbf_pull(iter->pbf, iter->options_len));
        return NULL;
    }

    /* Does the TLV fit in the options? */
    if (unlikely(iter->options_len < 2))
        goto badmsg;
    /* Now, pull the length */
    if (WARN_ON_ONCE(!pbf_pull(iter->pbf, 1)))
        goto badmsg;
    len = opt[1];
    /* len < 2 options are obviously invalid, as they don't include the TLV */
    if (unlikely(len < 2 || len > iter->options_len))
        goto badmsg;
    if (WARN_ON_ONCE(!pbf_pull(iter->pbf, len - 2)))
        goto badmsg;
    iter->options_len -= len;
    return (struct tcp_option *) opt;
badmsg:
    return (struct tcp_option *) ERR_PTR(-EBADMSG);
}

static const u8 tcp_opt_known_min[] = {
    [TCP_OPTION_END_OF_OPTIONS] = 0,
    [TCP_OPTION_NOP] = 0,
    [TCP_OPTION_MSS] = 4,
    [TCP_OPTION_WINDOW_SCALE] = 3,
    [TCP_OPTION_SACK_PERMITTED] = 2,
    [TCP_OPTION_SACK] = 2,
};

static __always_inline bool tcp_opt_bad(struct tcp_option *opt)
{
    if (IS_ERR(opt))
        return true;
    if (likely(opt->type < ARRAY_SIZE(tcp_opt_known_min)))
        return opt->len < tcp_opt_known_min[opt->type];
    /* Unknown options aren't bad */
    return false;
}

static int tcp_parse_synack_options(struct tcp_synack_options *opts, struct packetbuf *pbf,
                                    struct tcp_header *hdr)
{
    u16 options_len = tcp_header_data_off_to_length(hdr->doff) - sizeof(struct tcp_header);
    struct tcp_option_iter iter = {.pbf = pbf, .options_len = options_len};
    struct tcp_option *opt;

    if (!options_len)
        return 0;
    if (pbf_length(pbf) < options_len)
        return TCP_DROP_BAD_PACKET;

    while ((opt = tcp_options_next(&iter)))
    {
        u16 *data16;
        u8 *data;

        if (tcp_opt_bad(opt))
            return TCP_DROP_BAD_PACKET;

        data = (u8 *) (opt + 1);
        switch (opt->type)
        {
            case TCP_OPTION_WINDOW_SCALE:
                opts->snd_wnd_shift = data[0];
                if (opts->snd_wnd_shift > 14)
                {
                    /* ratelimited instead? */
                    pr_warn_once("tcp: TCP connection tried to use window shift > 14 (%u), "
                                 "truncating...\n",
                                 opts->snd_wnd_shift);
                    opts->snd_wnd_shift = 14;
                }

                opts->has_window_scale = 1;
                break;
            case TCP_OPTION_SACK_PERMITTED:
                opts->sacking = 1;
                break;
            case TCP_OPTION_MSS:
                data16 = (u16 *) data;
                opts->has_mss = 1;
                opts->mss = ntohs(*data16);
                if (opts->mss < TCP_MIN_MSS)
                    return TCP_DROP_BAD_PACKET;
                break;
        }
    }

    return 0;
}

static int tcp_input_syn_sent(struct tcp_socket *sock, struct packetbuf *pbf)
{
    int err;
    struct tcp_header *hdr = (struct tcp_header *) pbf->transport_header;

    if (hdr->ack)
    {
        /* If the ACK bit is set,
           If SEG.ACK =< ISS or SEG.ACK > SND.NXT, send a reset (unless the RST bit is set, if so
           drop the segment and return) - RFC9293
           */
        if (!after(hdr->ack_number, sock->snd_una) || after(hdr->ack_number, sock->snd_next))
        {
            if (!hdr->rst)
                __tcp_send_rst(pbf, hdr->ack_number, 0, 0);
            return TCP_DROP_SYN_BAD_ACK;
        }

        if (hdr->rst)
            goto reset;
        /* Fifth, if neither of the SYN or RST bits is set, then drop the segment and return. -
         * RFC9293 */
        if (!hdr->syn && !hdr->rst)
            return TCP_DROP_NO_SYN;

        struct tcp_synack_options opts = {};
        err = tcp_parse_synack_options(&opts, pbf, hdr);
        if (err)
            return err;

        sock->sacking = opts.sacking;
        if (opts.has_window_scale)
            sock->snd_wnd_shift = opts.snd_wnd_shift;
        if (opts.has_mss)
            sock->rcv_mss = opts.mss;

        sock->mss = min(sock->send_mss, sock->rcv_mss);
        if (!opts.has_window_scale)
        {
            /* Remote host does not support window scaling, use the traditional defaults. */
            sock->rcv_wnd_shift = 0;
        }

        /* ACK is cromulent, and this is a SYN-ACK. Good. */
        sock->rcv_next = hdr->sequence_number + 1;
        sock->rcv_wup = sock->rcv_next;
        tcp_init_congestion_control(sock);
        tcp_ack(sock, pbf, hdr);
        /* Window size on SYN and SYN ACK segments is never scaled. */
        sock->snd_wnd = ntohs(hdr->window_size);
        sock->snd_wl1 = hdr->sequence_number;
        sock->snd_wl2 = hdr->ack_number;
        tcp_send_ack(sock);
        tcp_set_state(sock, TCP_STATE_ESTABLISHED);

        sock->mss_for_ack = sock->mss * 10;
        wait_queue_wake_all(&sock->rx_wq);
        return 0;
    }

reset:
    if (hdr->rst)
    {
        /* If the ACK was acceptable (we checked above), reset. Otherwise, just drop the segment. */
        if (hdr->ack)
            tcp_reset(sock);
        return 0;
    }

    if (!hdr->syn)
        return TCP_DROP_NO_SYN;

    /* TODO: Handle SYN but no ACK */
    return 0;
}

static void tcp_ack_timeout(struct clockevent *ev)
{
    struct tcp_socket *sock = (struct tcp_socket *) ev->priv;
    sock->socket_lock.lock_bh();
    if (!sock->socket_lock.is_ours())
    {
        sock->delack_pending = 1;
        sock->proto_needs_work = true;
    }
    else
        tcp_send_ack(sock);

    sock->delack_active = 0;
    sock->socket_lock.unlock_bh();
}

static void tcp_sched_ack(struct tcp_socket *sock)
{
    sock->delack_pending = 1;
    sock->proto_needs_work = true;
}

static void tcp_send_ack_data(struct tcp_socket *sock, struct packetbuf *pbf)
{
    /*
    if (sock->delack_active)
        return;
    sock->delack_timer.callback = tcp_ack_timeout;
    sock->delack_timer.flags = 0;
    sock->delack_timer.deadline = clocksource_get_time() + 100 * NS_PER_MS;
    sock->delack_timer.priv = sock;
    timer_queue_clockevent(&sock->delack_timer);
    */

    sock->mss_for_ack -= pbf_length(pbf);
    if (sock->mss_for_ack <= 0)
    {
        sock->delack_pending = 0;
        sock->mss_for_ack = sock->mss * 10;
        tcp_send_ack(sock);
        return;
    }

    tcp_sched_ack(sock);
}

static inline bool seqs_overlap(u32 seq0, u32 seq0_end, u32 seq1, u32 seq1_end)
{
    return !after(seq0, seq1_end) && !after(seq1, seq0_end);
}

static void tcp_attempt_sack_merges(struct tcp_socket *sock)
{
    /* Attempt to merge all possible contiguous segments. No overlaps should
     * exist, and contiguous segments, other than the one we've just inserted,
     * should already be merged. */
    struct tcp_sack_range *s = &sock->sacks[0], *s2;
    u32 start, end;
    bool valid[4] = {false};
    int merged = 0;
    unsigned int i, j;

    if (sock->nr_sacks == 1)
        return;

    valid[0] = true;
    for (i = 1; i < sock->nr_sacks; i++)
    {
        s2 = &sock->sacks[i];
        start = s2->start;
        end = s2->end;
        valid[i] = true;
        if (seqs_overlap(start, end, s->start, s->end) || s->end == start || s->start == end)
        {
            /* Merge! */
            s->start = before(s->start, start) ? s->start : start;
            s->end = after(s->end, end) ? s->end : end;
            valid[i] = false;
            merged++;
        }
    }

    if (!merged)
        return;
    /* Prune newly unused blocks */
    for (i = 0; i < 4; i++)
    {
        if (valid[i])
            continue;
        /* Invalid block (merged). Seek forward and try to swap this with
         * something else. */
        for (j = i + 1; j < 4; j++)
        {
            if (valid[j])
            {
                valid[j] = false;
                valid[i] = true;
                sock->sacks[i] = sock->sacks[j];
                break;
            }
        }

        /* No valid block after us? Then we're finished. */
        if (j == 4)
            break;
    }
    sock->nr_sacks -= merged;
}

static void tcp_add_sack(struct tcp_socket *sock, u32 start, u32 end)
{
    struct tcp_sack_range *s, *sack_start;
    unsigned int i;

    sack_start = &sock->sacks[0];
    for (i = 0; i < sock->nr_sacks; i++)
    {
        s = &sock->sacks[i];
        /* Check if we can merge this sack */
        if (seqs_overlap(start, end, s->start, s->end) || s->end == start || s->start == end)
        {
            /* Merge! */
            s->start = before(s->start, start) ? s->start : start;
            s->end = after(s->end, end) ? s->end : end;
            if (s != sack_start)
            {
                struct tcp_sack_range tmp = *s;
                memmove(&sock->sacks[1], &sock->sacks[0], i * sizeof(struct tcp_sack_range));
                *sack_start = tmp;
            }
            goto out;
        }
    }

    /* We're dropping a SACK, send the pending SACK now */
    if (sock->nr_sacks == 4 && sock->sack_needs_send)
        tcp_send_ack(sock);

    memmove(&sock->sacks[1], &sock->sacks[0], 3 * sizeof(struct tcp_sack_range));
    sock->sacks[0] = {start, end};
    if (sock->nr_sacks < 4)
        sock->nr_sacks++;
out:
    sock->sack_needs_send = 1;
    sock->proto_needs_work = true;
    tcp_attempt_sack_merges(sock);
}

static void tcp_remove_sacks(struct tcp_socket *sock)
{
    if (bst_root_empty(&sock->out_of_order_tree))
    {
        sock->nr_sacks = 0;
        return;
    }

    for (unsigned int i = 0; i < sock->nr_sacks; i++)
    {
        if (!before(sock->rcv_next, sock->sacks[i].end))
        {
            /* Fully acked, move everything back */
            for (unsigned int j = i + 1; j < sock->nr_sacks; j++)
                sock->sacks[j - 1] = sock->sacks[j];
            sock->nr_sacks--;
            i--;
        }
        else if (after(sock->rcv_next, sock->sacks[i].start))
        {
            sock->sacks[i].start = sock->rcv_next;
        }
    }
}

static int tcp_do_out_of_order(struct tcp_socket *sock, struct packetbuf *pbf)
{
    struct packetbuf *pbf2;
    struct bst_node **nodep, *parent, *cur;
    u32 end_seq = pbf->tpi.seq + pbf->tpi.seq_len;
    u32 seq = pbf->tpi.seq;
    u32 other_end;
    bst_node_initialize(&pbf->bst_node);
    int res;

    /* Handle out of order segments by organizing them in a binary search tree (maple tree cannot be
     * used as it does not support wraparound). Special care needs to be had when walking the tree,
     * comparing the segments with wraparound protection and being mindful of segments overlapping
     * each other. */

    cur = sock->out_of_order_tree.root;
    nodep = &sock->out_of_order_tree.root;
    parent = NULL;

    if (sock->sacking)
        tcp_add_sack(sock, pbf->tpi.seq, pbf->tpi.seq + pbf->tpi.seq_len);

    while (cur)
    {
        pbf2 = container_of(cur, struct packetbuf, bst_node);
        other_end = pbf2->tpi.seq + pbf2->tpi.seq_len;

        if (before(seq, pbf2->tpi.seq))
        {
            res = -1;
            goto iterate;
        }

        /* <pbf2 start> ... <pbf start> ... <pbf2 end> */
        if (before(seq, other_end))
        {
            /* We're overlapping with this segment. Now check exactly how we're doing it, and deal
             * with it */
            if (!after(end_seq, other_end))
            {
                /* <pbf2 start> ... <pbf start> ... <pbf start> ... <pbf2 end>
                 * Fully contained, drop it as duplicate. */
                return TCP_DROP_OOO_DUP;
            }

            /* We now know end_seq > other_end */
            if (after(seq, pbf2->tpi.seq))
            {
                /* <pbf2 start> ... <seq> <pbf2 end> <end_seq>
                 * Partial overlap on the end there, eat this pbf's head */
                tcp_eat_head(pbf, other_end - seq);
            }
            else
            {
                /* seq == pbf2->seq and end_seq is beyond other_seq... Replace this segment and eat
                 * next nodes, if required */
                bst_replace_node(&sock->out_of_order_tree, &pbf2->bst_node, &pbf->bst_node);
                pbf_put_ref(pbf2);
                goto eat_next;
            }
        }

        /* Go right */
        res = 1;
    iterate:
        parent = cur;
        nodep = &cur->child[res > 0];
        cur = *nodep;
    }

    bst_link(nodep, parent, &pbf->bst_node);
    bst_update_rank_insert(&sock->out_of_order_tree, &pbf->bst_node, NULL);
eat_next:
    pbf_get(pbf);
    while ((
        pbf2 = bst_next_type(&sock->out_of_order_tree, &pbf->bst_node, struct packetbuf, bst_node)))
    {
        if (!after(end_seq, pbf2->tpi.seq))
            break;

        if (before(end_seq, pbf2->tpi.seq + pbf2->tpi.seq_len))
        {
            tcp_eat_head(pbf2, end_seq - pbf2->tpi.seq);
            break;
        }
        else
        {
            bst_delete(&sock->out_of_order_tree, &pbf2->bst_node);
            pbf_put_ref(pbf2);
        }
    }

    return 0;
}

static void tcp_clear_ooo(struct tcp_socket *sock);

static void tcp_handle_fin(struct tcp_socket *sock, struct packetbuf *pbf, struct tcp_header *hdr)
{
    /* If the FIN bit is set, signal the user "connection closing" and return any pending
     * RECEIVEs with same message, advance RCV.NXT over the FIN, and send an acknowledgment for
     * the FIN. Note that FIN implies PUSH for any segment text not yet delivered to the user. -
     * RFC9293 */

    if (pbf->tpi.seq_len == 1)
    {
        /* Segment with data was already acked and rcv_next adjusted, no need to do this again.
         */
        sock->rcv_next = pbf->tpi.seq + pbf->tpi.seq_len;
        tcp_send_ack(sock);
    }

    /* FIN means that any pending OoO data needs to be dropped. */
    tcp_clear_ooo(sock);

    sock->shutdown_state |= SHUTDOWN_RD;

    /* rcv_next advanced and acked, handle state transitions (these are all defined
     * per RFC) and ack it . */
    switch (sock->state)
    {
        case TCP_STATE_LAST_ACK:
            /* Note: LAST_ACK -> CLOSED means you can just destroy the socket, no problem. */
            tcp_set_state(sock, TCP_STATE_CLOSED);
            break;
        case TCP_STATE_SYN_RECEIVED:
        case TCP_STATE_ESTABLISHED:
            /* Move into CLOSE_WAIT (waiting for the client to CLOSE) */
            tcp_set_state(sock, TCP_STATE_CLOSE_WAIT);
            break;
        case TCP_STATE_FIN_WAIT_1:
            /* Simultaneous close - go to CLOSING and ack it */
            tcp_set_state(sock, TCP_STATE_CLOSING);
            break;
        case TCP_STATE_FIN_WAIT_2:
            tcp_time_wait(sock);
            break;
        default:
            pr_warn("tcp: FIN with state %u\n", sock->state);
            break;
    }
}

static void tcp_attempt_ooo_queue(struct tcp_socket *sock)
{
    struct packetbuf *pbf;
    bst_for_every_entry(&sock->out_of_order_tree, pbf, struct packetbuf, bst_node)
    {
        if (before(sock->rcv_next, pbf->tpi.seq))
        {
            /* Gap still exists, stop */
            break;
        }

        /* We could have a new segment that overrides this old segment, either partially or fully.
         * Partial overlaps just eat the old's head, else delete and put. */
        if (after(sock->rcv_next, pbf->tpi.seq))
        {
            if (before(sock->rcv_next, pbf->tpi.seq + pbf->tpi.seq_len))
                tcp_eat_head(pbf, sock->rcv_next - pbf->tpi.seq);
            else
            {
                bst_delete(&sock->out_of_order_tree, &pbf->bst_node);
                pbf_put_ref(pbf);
                continue;
            }
        }

        CHECK(pbf->tpi.seq == sock->rcv_next);
        bst_delete(&sock->out_of_order_tree, &pbf->bst_node);
        sock->rcv_next = pbf->tpi.seq + pbf->tpi.seq_len;
        if (unlikely(pbf->tpi.fin))
        {
            tcp_handle_fin(sock, pbf, (struct tcp_header *) pbf->transport_header);
            /* Don't bother queuing an empty FIN */
            if (!pbf_length(pbf))
            {
                pbf_put_ref(pbf);
                break;
            }
        }
        list_add_tail(&pbf->list_node, &sock->read_queue);
        if (unlikely(pbf->tpi.fin))
            break;
    }
}

static void tcp_rmem_pbf_dtor(struct packetbuf *pbf)
{
    sock_discharge_rmem_pbf(pbf->sock, pbf);
}

static void tcp_clear_ooo(struct tcp_socket *sock)
{
    struct packetbuf *pbf;

    bst_for_every_entry_delete(&sock->out_of_order_tree, pbf, struct packetbuf, bst_node)
        pbf_put_ref(pbf);
    sock->nr_sacks = 0;
}

static void tcp_compact_ooo(struct tcp_socket *sock)
{
    /* Really non-optimal, but this is supposed to be an edgecase (for now). */
    tcp_clear_ooo(sock);
}

static int tcp_queue_data(struct tcp_socket *sock, struct packetbuf *pbf)
{
    u32 seq = pbf->tpi.seq;
    const u32 end_seq = seq + pbf->tpi.seq_len;
    int err = 0;

    if (!after(end_seq, sock->rcv_next))
    {
        /* Completely old data, drop it. */
        tcp_send_ack(sock);
        return TCP_DROP_UNCROMULENT1;
    }

    if (before(seq, sock->rcv_next))
    {
        /* We partially overlap old stale data (before rcv_next), but still have useful data. Ok.
         * Lets eat the head. */
        tcp_eat_head(pbf, sock->rcv_next - seq);
        seq = pbf->tpi.seq;
    }

    if (after(end_seq, sock->rcv_next + tcp_receive_window(sock)))
    {
        /* Segment ends after the end of the window. Send an ACK and drop it. */
        tcp_send_ack(sock);
        return TCP_DROP_UNCROMULENT2;
    }

    if (unlikely(!sock_charge_rmem_pbf(sock, pbf)))
    {
        if (!bst_root_empty(&sock->out_of_order_tree))
        {
            tcp_compact_ooo(sock);
            if (unlikely(!sock_charge_rmem_pbf(sock, pbf)))
                return TCP_DROP_NO_RMEM;
        }
        else
        {
            /* No memory :( */
            return TCP_DROP_NO_RMEM;
        }
    }

    /* From now on, the dtor will take care of discharging the pbf */
    pbf->sock = sock;
    pbf->dtor = tcp_rmem_pbf_dtor;

    if (unlikely(sock->rcv_next != seq))
    {
        /* Schedule a duplicate ack since we're missing a packet. tcp_do_out_of_order will take care
         * of any sacking. */
        tcp_sched_ack(sock);
        err = tcp_do_out_of_order(sock, pbf);
        if (err)
            return err;
        return 0;
    }

    if (unlikely(pbf->tpi.fin))
    {
        tcp_handle_fin(sock, pbf, (struct tcp_header *) pbf->transport_header);
        if (!pbf_length(pbf))
            goto skip_queue;
    }

    list_add_tail(&pbf->list_node, &sock->read_queue);
    pbf_get(pbf);
skip_queue:
    sock->rcv_next = end_seq;

    if (unlikely(!bst_root_empty(&sock->out_of_order_tree)))
    {
        tcp_attempt_ooo_queue(sock);
        tcp_remove_sacks(sock);
    }

    wait_queue_wake_all(&sock->rx_wq);
    tcp_send_ack_data(sock, pbf);
    return 0;
}

/* Check segment sequence number for validity.
 *
 * Segment controls are considered valid, if the segment
 * fits to the window after truncation to the window. Acceptability
 * of data (and SYN, FIN, of course) is checked separately.
 * See tcp_data_queue(), for example.
 *
 * Also, controls (RST is main one) are accepted using RCV.WUP instead
 * of RCV.NXT. Peer still did not advance his SND.UNA when we
 * delayed ACK, so that hisSND.UNA<=ourRCV.WUP.
 * (borrowed from freebsd)
 */

static int tcp_sequence(const struct tcp_socket *sock, u32 seq, u32 end_seq)
{
    if (before(end_seq, sock->rcv_next))
        return TCP_DROP_UNCROMULENT1;

    if (after(seq, sock->rcv_next + tcp_receive_window(sock)))
        return TCP_DROP_UNCROMULENT2;

    return 0;
}

void tcp_reset(struct tcp_socket *sock)
{
    int err;
    switch (sock->state)
    {
        case TCP_STATE_SYN_SENT:
            err = ECONNREFUSED;
            break;
        case TCP_STATE_CLOSE_WAIT:
            err = EPIPE;
            break;
        default:
            err = ECONNRESET;
            break;
    }

    tcp_done_error(sock, err);
}

static inline void tcp_connreq_init(struct tcp_socket *sock, struct tcp_connreq *conn,
                                    struct packetbuf *pbf)
{
    struct tcp_header *hdr = (struct tcp_header *) pbf->transport_header;
    struct inet_route *route = &pbf->route;
    memset((void *) conn, 0, sizeof(*conn));
    spinlock_init(&conn->tc_lock);

    conn->tc_sock = sock;
    conn->tc_domain = pbf->domain;

    inet_sock_address from;
    inet_sock_address to;
    if (conn->tc_domain == AF_INET)
    {
        auto iphdr = (ip_header *) pbf->net_header;
        from = inet_sock_address{in_addr{iphdr->dest_ip}, hdr->dest_port};
        to = inet_sock_address{in_addr{iphdr->source_ip}, hdr->source_port};
    }
    else
    {
        auto iphdr = (ip6hdr *) pbf->net_header;
        from = inet_sock_address{iphdr->dst_addr, hdr->dest_port, route->nif->if_id};
        to = inet_sock_address{iphdr->src_addr, hdr->source_port, route->nif->if_id};
    }

    conn->tc_src = from;
    conn->tc_dst = to;
    conn->tc_iss = 64000;
    conn->tc_rcv_nxt = hdr->sequence_number + 1;
}

void tcp_kill_connreq(struct tcp_connreq *tc)
{
    bool was_dead;

    lockdep_assert_held(&tc->tc_lock);
    was_dead = tc->tc_dead != 0;
    if (!was_dead)
        tc->tc_dead = 1;
    spin_unlock(&tc->tc_lock);

    if (was_dead)
        return;

    tcp_remove_synack(tc);
    /* It's ok if the timer is still running. Timers implicitly run with preemption disabled, thus
     * RCU is implicitly excluded. Which means that the kfree_rcu()'s effects below should properly
     * exclude against any running timer, avoiding a UAF. */
    timer_cancel_try(&tc->retransmit_timer);
    if (tc->tc_syndata)
        pbf_put_ref(tc->tc_syndata);
    tc->tc_route.~inet_route();
    kfree_rcu(tc, tc_rcu_head);
}

/**
 * @brief Drop a TCP connreq from the queues
 * Note: req->tc_lock and rcu_read_lock are held
 *
 * @param req Request to be dropped and rcu-freed
 * @retval parent socket, locked and held.
 * @retval NULL is connreq is stale.
 */
static struct tcp_socket *__tcp_drop_connreq(struct tcp_connreq *conn)
{
    struct tcp_socket *parent = conn->tc_sock;

    lockdep_assert(rcu_read_lock_held());
    tcp_kill_connreq(conn);

    /* TRICKYNESS ENSUING: No locks are held at the moment. Because the connreq isn't dead
     * (!tc_dead) _and it's locked_, we know the parent socket is valid and alive. So we need to
     * dequeue and requeue ourselves in the parent socket. Because locking ordering goes:
     *  sock->lock -> connreq->tc_lock
     * we need to release our lock and relock from the top. This only works properly because we
     * hold the RCU read lock and the tcp_socket cache is TYPESAFE_BY_RCU. So, basically, in a nice
     * diagram:
     *  [grabbed connreq from queues, locked, !tc_dead, tc_sock valid] -> [tc_dead = 1, grab valid
     * sock pointer] -> [grab rcu read lock, unlock tc_lock (sock pointer type stability is
     * guaranteed)] -> [lock sock, lock tc_lock] -> [recheck tc_sock. If it changed, we got
     * killed by socket destruction].
     **/

    /* Under the RCU lock (reference has to be valid), grab the ref if not zero, then lock, then
     * recheck stuff. The ref makes it so socket_lock doesn't go byebye while we hold it.
     * TODO: Maybe we could avoid this?
     **/

    if (!parent->ref_not_zero())
        return NULL;

    parent->socket_lock.lock_bh();
    spin_lock(&conn->tc_lock);

    if (conn->tc_sock != parent)
    {
        /* Correctness note: when connreq is killed from the listener's side (usually, the listening
         * socket was closed), conn->tc_list_node was already unconditionally dropped from that
         * side. We don't need to do anything, despite having dealt with the rest of the connreq
         * destruction and kfree_rcu(). */
        parent->socket_lock.unlock_bh();
        spin_unlock(&conn->tc_lock);
        parent->unref();
        return NULL;
    }

    conn->tc_sock = NULL;
    list_remove(&conn->tc_list_node);

    /* conn tc_lock returned held, socket_lock returned held, parent ref'd */
    return parent;
}

/**
 * @brief Drop a TCP connreq from the queues
 * Note: req->tc_lock and rcu_read_lock are held
 *
 * @param req Request to be dropped and rcu-freed
 * @retval 0 if we dropped the request
 * @retval -ESTALE if we were too late
 */
static int tcp_drop_connreq(struct tcp_connreq *conn)
{
    struct tcp_socket *parent;

    parent = __tcp_drop_connreq(conn);
    if (!parent)
        return -ESTALE;
    spin_unlock(&conn->tc_lock);
    parent->socket_lock.unlock_bh();
    parent->unref();
    return 0;
}

#define TCP_SYNACK_RETRIES 5
#define TCP_SYNACK_RTO_NS  (500 * NS_PER_MS)

static void tcp_do_synack_retransmit(struct clockevent *ce)
{
    struct tcp_connreq *conn = (struct tcp_connreq *) ce->priv;

    /* The correctness of other users dropping a connreq without being the timer itself requires the
     * implicit protection of preemption being disabled (roughly implying RCU being held). */
    lockdep_assert(sched_is_preemption_disabled());

    rcu_read_lock();
    spin_lock(&conn->tc_lock);
    /* Dead? do nothing. */
    if (conn->tc_dead)
        goto out;

    if (conn->retry == TCP_SYNACK_RETRIES)
    {
        tcp_drop_connreq(conn);
        rcu_read_unlock();
        return;
    }

    tcp_send_synack(conn);
    conn->retry++;
    ce->deadline = clocksource_get_time() + (TCP_SYNACK_RTO_NS << conn->retry);
    timer_queue_clockevent(ce);
out:
    spin_unlock(&conn->tc_lock);
    rcu_read_unlock();
}

static void tcp_setup_synack_retransmit(struct tcp_connreq *conn)
{
    struct clockevent *ce = &conn->retransmit_timer;

    clockevent_init(ce, tcp_do_synack_retransmit, 0);
    ce->deadline = clocksource_get_time() + TCP_SYNACK_RTO_NS;
    ce->priv = conn;
}

static int tcp_input_listen(struct tcp_socket *sock, struct packetbuf *pbf)
{
    int err;
    struct tcp_connreq *connreq;
    struct tcp_header *hdr = (struct tcp_header *) pbf->transport_header;

    /* 1) An incoming RST should be ignored. Return */
    if (hdr->rst)
        return TCP_DROP_RST_ON_LISTEN;

    /* Any acknowledgment is bad if it arrives on a connection still in the LISTEN state. An
     * acceptable reset segment should be formed for any arriving ACK-bearing segment -- RFC9293
     */
    if (hdr->ack)
    {
        __tcp_send_rst(pbf, hdr->ack_number, 0, 0);
        return 0;
    }

    /* Fourth, other data or control: This should not be reached. Drop the segment and return. */
    if (!hdr->syn)
        return TCP_DROP_BAD_PACKET;

    /* This is a SYN. Parse it out and create a tcp_connreq for this */
    connreq = (struct tcp_connreq *) kmalloc(sizeof(*connreq), GFP_ATOMIC);
    if (!connreq)
        return -ENOMEM;
    tcp_connreq_init(sock, connreq, pbf);

    err = tcp_parse_synack_options(&connreq->tc_opts, pbf, hdr);
    if (err)
    {
        kfree(connreq);
        return -ENOMEM;
    }

    list_add_tail(&connreq->tc_list_node, &sock->conn_queue);

    if (pbf_length(pbf) > 0)
    {
        /* This SYN has data. Keep it. */
        connreq->tc_syndata = pbf;
        pbf_get(pbf);
    }

    tcp_setup_synack_retransmit(connreq);

    /* RCU keeps connreq alive after a (mostly theoretical) expiration. */
    rcu_read_lock();
    tcp_add_to_synacks(connreq);

    /* Queue the timer *after* adding to synacks. This is because subtle (mostly theoretical) races
     * can happen between tcp_setup_synack_retransmit and add_to_synacks, which could
     * (THEORETICALLY) result in a timer removing from synacks (on a full timeout) before being
     * initialized. */
    spin_lock(&connreq->tc_lock);
    err = 0;
    if (!connreq->tc_dead)
    {
        timer_queue_clockevent(&connreq->retransmit_timer);
        err = tcp_send_synack(connreq);
    }
    spin_unlock(&connreq->tc_lock);
    rcu_read_unlock();
    return err;
}

static void tcp_forget_child(struct tcp_socket *sock)
{
    sock_get(sock);
    hybrid_lock_bh(&sock->socket_lock);
    sock->dead = true;
    if (sock->state != TCP_STATE_CLOSED)
        tcp_send_active_reset(sock, GFP_ATOMIC);
    tcp_done_error(sock, ESTALE);
    hybrid_unlock_bh(&sock->socket_lock);
    sock_put(sock);
}

static int tcp_input_conn(struct tcp_connreq *conn, struct packetbuf *pbf)
{
    struct tcp_socket *sock, *parent;
    struct tcp_header *hdr = (struct tcp_header *) pbf->transport_header;
    u32 end_seq;
    u32 ack = ntohl(hdr->ack_number);
    int err;
    bool on_ipv4_mode = false;
    CHECK(spin_lock_held(&conn->tc_lock));

    pbf->tpi.seq = ntohl(hdr->sequence_number);
    pbf->tpi.seq_len = pbf_length(pbf) -
                       (tcp_header_data_off_to_length(hdr->doff) - sizeof(tcp_header)) +
                       (hdr->syn + hdr->fin);
    end_seq = pbf->tpi.seq + pbf->tpi.seq_len;

    /* Check if the incoming segment ACKs the SYNACK */
    err = TCP_DROP_BAD_PACKET;
    if (!hdr->ack)
        goto err_unlock;
    err = TCP_DROP_UNCROMULENT1;
    if (before(end_seq, conn->tc_rcv_nxt))
        goto err_unlock;
    /* If SND.UNA < SEG.ACK =< SND.NXT, then set SND.UNA <- SEG.ACK */
    err = TCP_DROP_ACK_DUP;
    if (!after(ack, conn->tc_iss))
        goto err_unlock;
    err = TCP_DROP_ACK_UNSENT;
    if (after(ack, conn->tc_iss + 1))
        goto err_unlock;

    /* Make this connreq into a real socket */
    sock = (struct tcp_socket *) tcp_create_socket(SOCK_STREAM);
    if (!sock)
    {
        err = -ENOMEM;
        goto err_unlock;
    }

    parent = conn->tc_sock;
    sock->rcv_mss = conn->tc_domain == AF_INET ? 536 : 1220;
    sock->send_mss = conn->tc_our_mss;
    sock->rcv_next = sock->rcv_wup = conn->tc_rcv_nxt;
    sock->snd_una = sock->high_seq = conn->tc_iss;
    sock->snd_next = sock->snd_una + 1;
    sock->sk_rcvbuf = parent->sk_rcvbuf;
    sock->sk_sndbuf = parent->sk_sndbuf;
    sock->rcvbuf_locked = parent->rcvbuf_locked;
    sock->sndbuf_locked = parent->sndbuf_locked;

    if (conn->tc_opts.has_mss)
        sock->rcv_mss = conn->tc_opts.mss;
    if (conn->tc_opts.has_window_scale)
    {
        sock->snd_wnd = (u32) ntohs(hdr->window_size) << conn->tc_opts.snd_wnd_shift;
        sock->snd_wnd_shift = conn->tc_opts.snd_wnd_shift;
        sock->rcv_wnd = tcp_select_initial_win(sock);
        sock->rcv_wnd_shift = tcp_calculate_win_scale(sock->rcv_wnd);
    }
    else
    {
        /* Remote host does not support window scaling, use the traditional defaults. */
        sock->snd_wnd = ntohs(hdr->window_size);
        sock->rcv_wnd = min<u32>(tcp_select_initial_win(sock), UINT16_MAX);
        sock->snd_wnd_shift = 0;
        sock->rcv_wnd_shift = 0;
    }

    if (conn->tc_opts.sacking)
        sock->sacking = 1;

    on_ipv4_mode = conn->tc_domain == AF_INET && conn->tc_sock->domain == AF_INET6;

    sock->dest_addr = conn->tc_dst;
    sock->src_addr = conn->tc_src;
    sock->ipv4_on_inet6 = on_ipv4_mode;
    sock->route_cache = cul::move(conn->tc_route);
    sock->route_cache_valid = 1;
    sock->proto_domain =
        conn->tc_sock->domain == AF_INET ? ip::v4::get_v4_proto() : ip::v6::get_v6_proto();
    sock->domain = conn->tc_sock->domain;
    sock->proto = conn->tc_sock->proto;
    sock->type = conn->tc_sock->type;

    /* Note: We bind while holding tc_lock, so no segments may get lost. Others may observe the
     * !dead connreq in the lists, or a bound socket, but never neither. */
    if (WARN_ON(!inet_proto_family::add_socket(sock)))
    {
        /* This should not be possible... */
        kfree(sock);
        err = -EINVAL;
        goto err_unlock;
    }

    sock->mss = min(sock->send_mss, sock->rcv_mss);
    tcp_init_congestion_control(sock);

    /* We'll put our state as SYN_RECEIVED. The generic receive code will take care of moving our
     * state forwards. */
    /* TODO: https://datatracker.ietf.org/doc/html/rfc9293#section-3.10.7.4-2.5.2.2.2.2.2.2.1 */
    tcp_set_state(sock, TCP_STATE_SYN_RECEIVED);
    sock->connected = true;
    sock->bound = true;

    /* Now that we're releasing the lock, we need to tell new segments to go for the proper bound
     * socket instead. */
    /* tc_dead shan't be set here. */
    WARN_ON(conn->tc_dead);
    rcu_read_lock();

    /* __tcp_drop_connreq unlocks and kills the conn. The RCU lock keeps it alive. */
    parent = __tcp_drop_connreq(conn);
    if (!parent)
    {
        /* Stale :/ Send a RST and bail. */
        rcu_read_unlock();
        tcp_forget_child(sock);
        return 0;
    }

    /* We can double up this conn_queue as a list node, because sock->conn_queue will never be
     * in a LISTEN state */
    list_add_tail(&sock->conn_queue, &parent->accept_queue);
    wait_queue_wake_all(&parent->rx_wq);
    spin_unlock(&conn->tc_lock);
    parent->socket_lock.unlock_bh();
    parent->unref();
    rcu_read_unlock();
    return 0;
err_unlock:
    spin_unlock(&conn->tc_lock);
    return err;
}

static int tcp_parse_options(struct tcp_socket *sock, struct packetbuf *pbf)
{
    struct tcp_header *hdr = (struct tcp_header *) pbf->transport_header;
    u16 options_len = tcp_header_data_off_to_length(hdr->doff) - sizeof(struct tcp_header);
    struct tcp_option_iter iter = {.pbf = pbf, .options_len = options_len};
    struct tcp_option *opt;

    if (pbf_length(pbf) < options_len)
        return TCP_DROP_BAD_PACKET;

    while ((opt = tcp_options_next(&iter)))
    {
        if (tcp_opt_bad(opt))
            return TCP_DROP_BAD_PACKET;

        switch (opt->type)
        {
            case TCP_OPTION_SACK:
                if (!sock->sacking)
                    return TCP_DROP_BAD_PACKET;
                /* TODO: Actually sack */
                break;
            default:
                /* Ignore unknown options*/
                break;
        }
    }

    return 0;
}

int tcp_input(struct tcp_socket *sock, struct packetbuf *pbf)
{
    unsigned int seg_len;
    u32 seq;
    int err;
    struct tcp_header *hdr = (struct tcp_header *) pbf->transport_header;
    /* Byte swap fields before being used by the rest of the network stack - this will save us a
     * bunch of byteswaps and annoying code. */
    hdr->ack_number = ntohl(hdr->ack_number);
    hdr->sequence_number = ntohl(hdr->sequence_number);
    seg_len = pbf_length(pbf) - (tcp_header_data_off_to_length(hdr->doff) - sizeof(tcp_header));
    seq = hdr->sequence_number;

    pbf->tpi.seq_len = seg_len + (hdr->syn + hdr->fin);
    pbf->tpi.seq = seq;
    pbf->tpi.syn = hdr->syn;
    pbf->tpi.ack = hdr->ack;
    pbf->tpi.fin = hdr->fin;
    pbf->tpi.rst = hdr->rst;

// TCP_DEBUG
#ifdef TCP_DEBUG
    int i = 0;
    char flags[6];
    if (hdr->syn)
        flags[i++] = 'S';
    if (hdr->ack)
        flags[i++] = 'A';
    if (hdr->fin)
        flags[i++] = 'F';
    if (hdr->rst)
        flags[i++] = 'R';
    flags[i++] = 0;
    pr_warn("flags %s seq %u seqlen %u rcv next %u rcv wnd %u\n", flags, pbf->tpi.seq,
            pbf->tpi.seq_len, sock->rcv_next, sock->rcv_wnd);
#endif

    if (sock->state == TCP_STATE_LISTEN)
        return tcp_input_listen(sock, pbf);
    if (sock->state == TCP_STATE_SYN_SENT)
        return tcp_input_syn_sent(sock, pbf);
    switch (sock->state)
    {
        default:
            return 0;
        case TCP_STATE_FIN_WAIT_1:
        case TCP_STATE_FIN_WAIT_2:
        case TCP_STATE_CLOSE_WAIT:
        case TCP_STATE_CLOSING:
        case TCP_STATE_LAST_ACK:
        case TCP_STATE_ESTABLISHED:
        case TCP_STATE_SYN_RECEIVED:
        case TCP_STATE_TIME_WAIT:;
            /* fallthrough */
    }

    if (hdr->doff > 5)
    {
        err = tcp_parse_options(sock, pbf);
        if (err)
            goto not_acceptable;
    }

    /* There are four cases for the acceptability test for an incoming segment: - RFC9293 */
    err = tcp_sequence(sock, pbf->tpi.seq, pbf->tpi.seq + pbf->tpi.seq_len);
    if (err)
        goto not_acceptable;

    /* Second, check the RST bit: */
    if (unlikely(hdr->rst))
    {
        /* TODO: RFC 5961 */
        tcp_reset(sock);
        return 0;
    }

    if (hdr->syn)
    {
        /* RFC 5961 recommends that in these synchronized states, if the SYN bit is set,
         * irrespective of the sequence number, TCP endpoints MUST send a "challenge ACK" to the
         * remote peer */
        tcp_send_ack(sock);
        return TCP_DROP_BAD_SYN;
    }

    if (!hdr->ack)
        return TCP_DROP_NOACK;

    if (sock->state == TCP_STATE_SYN_RECEIVED)
    {
        /* If SND.UNA < SEG.ACK =< SND.NXT, then enter ESTABLISHED state and continue processing
         */
        if (after(hdr->ack_number, sock->snd_una) && !after(hdr->ack_number, sock->snd_next))
        {
            tcp_set_state(sock, TCP_STATE_ESTABLISHED);
            sock->snd_wnd = (u32) ntohs(hdr->window_size) << sock->snd_wnd_shift;
            sock->snd_wl1 = hdr->sequence_number;
            sock->snd_wl2 = hdr->ack_number;
        }
        /* TODO: If the segment acknowledgment is not acceptable, form a reset segment and send
         * it
         */
    }

    err = tcp_ack(sock, pbf, hdr);
    if (err && err != TCP_DROP_ACK_DUP)
        return err;
    if (!err)
    {
        if (sock->state == TCP_STATE_LAST_ACK)
        {
            /* Move it to CLOSED by virtue of tcp_done() and return. The socket
             * should not be destroyed right now, only after the unlock.
             */
            if (sock->snd_una == sock->snd_next && list_is_empty(&sock->output_queue))
                tcp_done(sock);
            return 0;
        }
    }

    switch (sock->state)
    {
        case TCP_STATE_CLOSE_WAIT:
        case TCP_STATE_CLOSING:
        case TCP_STATE_LAST_ACK:
        case TCP_STATE_TIME_WAIT:
            /* This should not occur since a FIN has been received from the
             * remote side. Ignore the segment, if its new. */
            if (!before(seq, sock->rcv_next) || after(seq + pbf->tpi.seq_len, sock->rcv_next))
                break;
            /* fallthrough */
        case TCP_STATE_FIN_WAIT_1:
        case TCP_STATE_FIN_WAIT_2: {
            if (sock->shutdown_state & SHUTDOWN_RD && !before(pbf->tpi.seq, sock->rcv_next) &&
                after(seq + pbf->tpi.seq_len - pbf->tpi.fin, sock->rcv_next))
            {
                /* Socket is shut down for reading, and someone sent a segment with data? And it's
                 * not an old segment? Reset the connection. */
                tcp_send_rst(sock, pbf);
                break;
            }
        }
            /* fallthrough */
        case TCP_STATE_ESTABLISHED: {
            if (seg_len > 0 || hdr->fin)
                err = tcp_queue_data(sock, pbf);
            break;
        }
        default:
            /* No other state should reach this */
            WARN_ON_ONCE(1);
            break;
    }

    return err;
not_acceptable:
    if (!hdr->rst)
        tcp_send_ack(sock);
    return err;
}

static int tcp_in_pbf(struct tcp_socket *sock, struct packetbuf *pbf)
{
    int err;

    sock->socket_lock.lock_bh();
    if (!sock->socket_lock.is_ours())
    {
        pbf_get(pbf);
        sock->add_backlog(&pbf->list_node);
        sock->socket_lock.unlock_bh();
        return 0;
    }

    err = tcp_input(sock, pbf);
    if (err)
        pr_info("segment drop %d\n", err);
    if (sock->socket_lock.is_ours())
    {
        if (sock->sack_needs_send)
            tcp_send_ack(sock);
    }
    sock->socket_lock.unlock_bh();
    return err;
}

bool validate_tcp_packet(const tcp_header *header, size_t size)
{
    auto flags = ntohs(header->data_offset_and_flags);

    uint16_t data_off = flags >> TCP_DATA_OFFSET_SHIFT;
    size_t off_bytes = tcp_header_data_off_to_length(data_off);

    if (off_bytes > size + sizeof(struct tcp_header)) [[unlikely]]
        return false;

    if (off_bytes < sizeof(tcp_header)) [[unlikely]]
        return false;

    return true;
}

static void tcp_rst_closed(struct packetbuf *pbf, struct tcp_header *hdr)
{
    int ack;
    u32 ack_nr, seq;
    if (!hdr->ack)
    {
        /* <SEQ=0><ACK=SEG.SEQ+SEG.LEN><CTL=RST,ACK> */
        u32 len = pbf_length(pbf) -
                  (tcp_header_data_off_to_length(hdr->doff) - sizeof(struct tcp_header)) +
                  hdr->syn + hdr->fin;
        ack = 1;
        ack_nr = htonl(ntohl(hdr->sequence_number) + len);
        seq = 0;
    }
    else
    {
        /* <SEQ=SEG.ACK><CTL=RST> */
        seq = hdr->ack_number;
        ack = 0;
        ack_nr = 0;
    }

    __tcp_send_rst(pbf, seq, ack_nr, ack);
}

int tcp_handle_packet(const inet_route &route, packetbuf *buf)
{
    struct tcp_connreq *conn;
    int err;
    auto ip_header = (struct ip_header *) buf->net_header;
    auto header = (struct tcp_header *) pbf_pull(buf, sizeof(struct tcp_header));

    if (!header || !validate_tcp_packet(header, buf->length())) [[unlikely]]
        return TCP_DROP_BAD_PACKET;

    buf->domain = AF_INET;
    buf->transport_header = (unsigned char *) header;

    // TCP connections don't run on broadcast/mcast
    if (route.flags & (INET4_ROUTE_FLAG_BROADCAST | INET4_ROUTE_FLAG_MULTICAST))
        return TCP_DROP_BAD_PACKET;

    conn = tcp4_find_synacks(ip_header->source_ip, header->source_port, ip_header->dest_ip,
                             header->dest_port);
    if (unlikely(conn))
    {
        err = tcp_input_conn(conn, buf);
        if (err)
        {
            pr_info("input_conn drop %d\n", err);
            return err;
        }
        /* Fallthrough. Generic code will handle the rest of the connection */
    }

    ref_guard<tcp_socket> socket{inet_resolve_socket_conn<tcp_socket>(
        ip_header->source_ip, header->source_port, header->dest_port, IPPROTO_TCP, route.nif,
        &tcp_proto)};

    if (!socket || socket->state == TCP_STATE_CLOSED)
    {
        /* If the state is CLOSED (i.e., TCB does not exist), then all data in the incoming
         * segment is discarded. An incoming segment containing a RST is discarded. An incoming
         * segment not containing a RST causes a RST to be sent in response --RFC9293 */
        if (!header->rst)
            tcp_rst_closed(buf, header);
        /* No socket bound, bad packet. */
        return TCP_DROP_NOSOCK;
    }

    return tcp_in_pbf(socket.get(), buf);
}

int tcp6_handle_packet(const inet_route &route, packetbuf *buf)
{
    auto ip_header = (struct ip6hdr *) buf->net_header;
    auto header = (struct tcp_header *) pbf_pull(buf, sizeof(struct tcp_header));
    struct tcp_connreq *conn;
    int err;

    if (!header || !validate_tcp_packet(header, buf->length())) [[unlikely]]
        return TCP_DROP_BAD_PACKET;

    buf->domain = AF_INET6;
    buf->transport_header = (unsigned char *) header;

    // TCP connections don't run on broadcast/mcast
    if (route.flags & (INET4_ROUTE_FLAG_BROADCAST | INET4_ROUTE_FLAG_MULTICAST))
        return TCP_DROP_BAD_PACKET;

    conn = tcp6_find_synacks(ip_header->src_addr, header->source_port, ip_header->dst_addr,
                             header->dest_port, route.nif->if_id);
    if (unlikely(conn))
    {
        err = tcp_input_conn(conn, buf);
        if (err)
        {
            pr_info("input_conn drop %d\n", err);
            return err;
        }
        /* Fallthrough. Generic code will handle the rest of the connection */
    }

    ref_guard<tcp_socket> socket{inet6_resolve_socket_conn<tcp_socket>(
        ip_header->src_addr, header->source_port, ip_header->dst_addr, header->dest_port,
        IPPROTO_TCP, route.nif, &tcp_proto)};

    if (!socket || socket->state == TCP_STATE_CLOSED)
    {
        /* If the state is CLOSED (i.e., TCB does not exist), then all data in the incoming
         * segment is discarded. An incoming segment containing a RST is discarded. An incoming
         * segment not containing a RST causes a RST to be sent in response --RFC9293 */
        if (!header->rst)
            tcp_rst_closed(buf, header);
        /* No socket bound, bad packet. */
        return TCP_DROP_NOSOCK;
    }

    return tcp_in_pbf(socket.get(), buf);
}
