/* SPDX-License-Identifier: MIT
 * C ABI boundary for DPDK's inline mbuf API and versioned ethdev structs.
 * All policy, queue ownership, batching and packet processing live in Rust.
 */
#include <rte_ethdev.h>
#include <rte_mbuf.h>
#include <string.h>

int rr_port(uint16_t id, struct rte_mempool *pool, const char *expected,
            const unsigned char *addr)
{
    struct rte_eth_dev_info info;
    struct rte_eth_conf conf = {0};
    struct rte_ether_addr mac;
    uint16_t rx = 512, tx = 512;
    int rc = rte_eth_dev_info_get(id, &info);
    if (rc < 0) return rc;
    if (strcmp(info.driver_name, expected)) {
        fprintf(stderr, "unexpected driver %s (wanted %s)\n", info.driver_name, expected);
        return -ENODEV;
    }
    fprintf(stderr, "DPDK port %u %s max_rx=%u max_tx=%u queues=1/1\n",
            id, info.driver_name, info.max_rx_queues, info.max_tx_queues);
    rc = rte_eth_dev_configure(id, 1, 1, &conf);
    if (rc < 0) return rc;
    rc = rte_eth_dev_adjust_nb_rx_tx_desc(id, &rx, &tx);
    if (rc < 0) return rc;
    rc = rte_eth_rx_queue_setup(id, 0, rx, SOCKET_ID_ANY, NULL, pool);
    if (rc < 0) return rc;
    rc = rte_eth_tx_queue_setup(id, 0, tx, SOCKET_ID_ANY, NULL);
    if (rc < 0) return rc;
    rc = rte_eth_macaddr_get(id, &mac);
    if (rc < 0) return rc;
    rc = rte_eth_dev_start(id);
    if (rc < 0) return rc;
    return memcmp(mac.addr_bytes, addr, RTE_ETHER_ADDR_LEN) != 0;
}

uint16_t rr_rx(uint16_t id, struct rte_mbuf **p, uint16_t n)
{
    return rte_eth_rx_burst(id, 0, p, n);
}
uint16_t rr_tx(uint16_t id, struct rte_mbuf **p, uint16_t n)
{
    return rte_eth_tx_burst(id, 0, p, n);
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
