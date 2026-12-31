/* SPDX-License-Identifier: MIT
 * C ABI boundary for DPDK's inline mbuf API and versioned ethdev structs.
 * All policy, queue ownership, batching and packet processing live in Rust.
 */
#include <rte_ethdev.h>
#include <rte_mbuf.h>
#include <rte_prefetch.h>
#include <string.h>

/* Return the usable symmetric queue count, not just the RX limit. */
int rr_capacity(uint16_t id, const char *expected)
{
    struct rte_eth_dev_info info;
    int rc = rte_eth_dev_info_get(id, &info);
    if (rc < 0) return rc;
    if (!info.driver_name || strcmp(info.driver_name, expected)) return -ENODEV;
    uint16_t limit = RTE_MIN(info.max_rx_queues, info.max_tx_queues);
    if (limit > 1 && !strcmp(expected, "net_r8169") &&
        (!(info.rx_offload_capa & RTE_ETH_RX_OFFLOAD_RSS_HASH) ||
         !(info.flow_type_rss_offloads & (RTE_ETH_RSS_IP | RTE_ETH_RSS_TCP | RTE_ETH_RSS_UDP))))
        return 1;
    return limit;
}

int rr_port(uint16_t id, struct rte_mempool *pool, const unsigned char *addr,
            uint16_t queues, uint16_t rx)
{
    struct rte_eth_dev_info info;
    struct rte_eth_conf conf = {0};
    struct rte_ether_addr mac;
    uint16_t tx = 512;
    int rc = rte_eth_dev_info_get(id, &info);
    if (rc < 0) return rc;
    if (!queues || queues > info.max_rx_queues || queues > info.max_tx_queues)
        return -ENOTSUP;
    if (queues > 1 && !strcmp(info.driver_name, "net_r8169")) {
        conf.rxmode.mq_mode = RTE_ETH_MQ_RX_RSS;
        conf.rxmode.offloads = RTE_ETH_RX_OFFLOAD_RSS_HASH;
        conf.rx_adv_conf.rss_conf.rss_hf = info.flow_type_rss_offloads &
            (RTE_ETH_RSS_IP | RTE_ETH_RSS_TCP | RTE_ETH_RSS_UDP);
        if (!conf.rx_adv_conf.rss_conf.rss_hf ||
            !(info.rx_offload_capa & RTE_ETH_RX_OFFLOAD_RSS_HASH)) return -ENOTSUP;
    }
    rc = rte_eth_dev_configure(id, queues, queues, &conf);
    if (rc < 0) return rc;
    rc = rte_eth_dev_adjust_nb_rx_tx_desc(id, &rx, &tx);
    if (rc < 0) return rc;
    for (uint16_t q = 0; q < queues; ++q) {
        rc = rte_eth_rx_queue_setup(id, q, rx, SOCKET_ID_ANY, NULL, pool);
        if (rc < 0) return rc;
        rc = rte_eth_tx_queue_setup(id, q, tx, SOCKET_ID_ANY, NULL);
        if (rc < 0) return rc;
    }
    rc = rte_eth_macaddr_get(id, &mac);
    if (rc < 0) return rc;
    rc = rte_eth_dev_start(id);
    if (rc < 0) return rc;
    if (conf.rxmode.mq_mode == RTE_ETH_MQ_RX_RSS) {
        struct rte_eth_rss_conf active = {0};
        if (rte_eth_dev_rss_hash_conf_get(id, &active) != 0 ||
            !(active.rss_hf & conf.rx_adv_conf.rss_conf.rss_hf))
            return 2; /* Started, but RSS not confirmed. Stop before retry. */
    }
    fprintf(stderr, "DPDK port %u %s max_rx=%u max_tx=%u rx_desc=%u rss=%u queues=%u/%u\n",
            id, info.driver_name, info.max_rx_queues, info.max_tx_queues,
            rx, conf.rxmode.mq_mode == RTE_ETH_MQ_RX_RSS, queues, queues);
    return memcmp(mac.addr_bytes, addr, RTE_ETHER_ADDR_LEN) != 0;
}

uint16_t rr_rx(uint16_t id, uint16_t q, struct rte_mbuf **p, uint16_t n)
{
    uint16_t count = rte_eth_rx_burst(id, q, p, n);
    for (uint16_t i = 1; i < count; ++i)
        rte_prefetch0(rte_pktmbuf_mtod(p[i], const void *));
    return count;
}
uint16_t rr_tx(uint16_t id, uint16_t q, struct rte_mbuf **p, uint16_t n)
{
    return rte_eth_tx_burst(id, q, p, n);
}
void rr_free(struct rte_mbuf *m) { rte_pktmbuf_free(m); }
unsigned char *rr_data(struct rte_mbuf *m, uint16_t *len)
{
    if (!rte_pktmbuf_is_contiguous(m) || rte_mbuf_refcnt_read(m) != 1 ||
        !RTE_MBUF_DIRECT(m) || m->pkt_len != m->data_len)
        return NULL;
    *len = m->data_len;
    return rte_pktmbuf_mtod(m, unsigned char *);
}
