#include "packet_parser.h"
#include "../protocol/ethernet.h"
#include "../protocol/ip.h"
#include "../protocol/tcp.h"
#include "../protocol/udp.h"
#include "../protocol/tls.h"
#include "../protocol/dns.h"
#include "../core/config.h"

#include <arpa/inet.h>
#include <string.h>

#ifdef USE_DPDK
int packet_parse_mbuf(struct rte_mbuf *mbuf, struct packet_info *info)
{
    uint32_t pkt_len;
    uint8_t scratch[UINT16_MAX];
    const void *packet_data;

    if (!mbuf || !info) {
        return -1;
    }

    pkt_len = rte_pktmbuf_pkt_len(mbuf);
    if (pkt_len == 0 || pkt_len > sizeof(scratch)) {
        memset(info, 0, sizeof(*info));
        return -1;
    }

    /* rte_pktmbuf_read supports both contiguous and chained mbufs. */
    packet_data = rte_pktmbuf_read(mbuf, 0, pkt_len, scratch);
    if (!packet_data) {
        memset(info, 0, sizeof(*info));
        return -1;
    }

    return packet_parse_buffer((const uint8_t *)packet_data, pkt_len, info);
}
#endif

int packet_parse_buffer(const uint8_t *packet, size_t len, struct packet_info *info)
{
    const eth_hdr_t *eth;
    const ip_hdr_t *ip;
    size_t ip_offset = sizeof(eth_hdr_t);
    size_t ip_hdr_len_val;
    size_t ip_end;
    size_t l4_offset;
    uint16_t ip_total_len_val;
    uint16_t service_port;

    if (!info) {
        return -1;
    }
    memset(info, 0, sizeof(*info));

    if (!packet || len < sizeof(eth_hdr_t)) {
        return -1;
    }

    eth = (const eth_hdr_t *)packet;
    info->ether_type = ether_get_type(eth);
    if (info->ether_type != ETHER_TYPE_IPv4) {
        return 0;
    }

    if (len < ip_offset + sizeof(ip_hdr_t)) {
        return -1;
    }

    ip = (const ip_hdr_t *)(packet + ip_offset);
    if ((ip->version_ihl >> 4) != 4) {
        return -1;
    }

    ip_hdr_len_val = ip_hdr_len(ip);
    ip_total_len_val = ip_total_len(ip);
    if (ip_hdr_len_val < sizeof(ip_hdr_t) ||
        ip_hdr_len_val > len - ip_offset ||
        ip_total_len_val < ip_hdr_len_val ||
        ip_total_len_val > len - ip_offset) {
        return -1;
    }

    ip_end = ip_offset + ip_total_len_val;
    l4_offset = ip_offset + ip_hdr_len_val;

    info->ip_version = 4;
    info->ip_protocol = ip_protocol(ip);
    info->total_len = ip_total_len_val;
    info->key.src_ip = ip_src_addr(ip);
    info->key.dst_ip = ip_dst_addr(ip);
    info->key.protocol = info->ip_protocol;

    /* Non-initial IPv4 fragments do not carry an L4 header. */
    if ((ntohs(ip->fragment_offset) & 0x1FFFu) != 0) {
        info->valid = true;
        return 0;
    }

    if (info->ip_protocol == IPPROTO_TCP) {
        const tcp_hdr_t *tcp;
        size_t tcp_hdr_len_val;
        size_t payload_offset;

        if (ip_end - l4_offset < sizeof(tcp_hdr_t)) {
            return -1;
        }
        tcp = (const tcp_hdr_t *)(packet + l4_offset);
        tcp_hdr_len_val = tcp_hdr_len(tcp);
        if (tcp_hdr_len_val < sizeof(tcp_hdr_t) ||
            tcp_hdr_len_val > ip_end - l4_offset) {
            return -1;
        }

        info->tcp_syn = tcp_is_syn(tcp);
        info->tcp_ack = tcp_is_ack(tcp);
        info->tcp_initial_syn = info->tcp_syn && !info->tcp_ack;

        info->key.src_port = tcp_src_port(tcp);
        info->key.dst_port = tcp_dst_port(tcp);
        info->dst_port = info->key.dst_port;
        service_port = info->key.dst_port;

        payload_offset = l4_offset + tcp_hdr_len_val;
        if ((info->key.dst_port == PORT_HTTPS ||
             info->key.src_port == PORT_HTTPS) &&
            payload_offset < ip_end) {
            /* TLS parsing is packet-local; TCP stream reassembly is separate. */
            (void)tls_record_parse(packet + payload_offset,
                                   ip_end - payload_offset, &info->tls);
        }
        if (service_port != PORT_HTTP && service_port != PORT_HTTPS) {
            service_port = info->key.src_port;
        }
    } else if (info->ip_protocol == IPPROTO_UDP) {
        const udp_hdr_t *udp;
        uint16_t udp_len;
        size_t payload_offset;

        if (ip_end - l4_offset < sizeof(udp_hdr_t)) {
            return -1;
        }
        udp = (const udp_hdr_t *)(packet + l4_offset);
        udp_len = udp_length(udp);
        if (udp_len < sizeof(udp_hdr_t) || udp_len > ip_end - l4_offset) {
            return -1;
        }

        info->key.src_port = udp_src_port(udp);
        info->key.dst_port = udp_dst_port(udp);
        info->dst_port = info->key.dst_port;
        service_port = info->key.dst_port;

        payload_offset = l4_offset + sizeof(udp_hdr_t);
        if ((info->key.dst_port == PORT_DNS || info->key.src_port == PORT_DNS) &&
            payload_offset < l4_offset + udp_len) {
            (void)dns_parse(packet + payload_offset,
                            l4_offset + udp_len - payload_offset, &info->dns);
        }
        if (service_port != PORT_DNS) {
            service_port = info->key.src_port;
        }
    } else {
        service_port = 0;
        if (info->ip_protocol == IPPROTO_ICMP) {
            info->app_protocol = APP_PROTO_ICMP;
        }
    }

    info->app_protocol = packet_detect_app_protocol(
        packet, ip_end, info->ip_protocol, service_port);
    info->valid = true;
    return 0;
}

uint8_t packet_detect_app_protocol(const uint8_t *packet, size_t len,
                                   uint8_t protocol, uint16_t dst_port)
{
    (void)packet;
    (void)len;

    if (protocol == IPPROTO_TCP) {
        if (dst_port == PORT_HTTP) {
            return APP_PROTO_HTTP;
        }
        if (dst_port == PORT_HTTPS) {
            return APP_PROTO_HTTPS;
        }
    } else if (protocol == IPPROTO_UDP && dst_port == PORT_DNS) {
        return APP_PROTO_DNS;
    } else if (protocol == IPPROTO_ICMP) {
        return APP_PROTO_ICMP;
    }

    return APP_PROTO_UNKNOWN;
}
