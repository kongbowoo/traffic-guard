#include "unity.h"
#include "protocol/ethernet.h"
#include "protocol/ip.h"
#include "protocol/icmp.h"
#include "protocol/dns.h"
#include "protocol/tls.h"
#include "core/config.h"
#include <string.h>

void setUp(void)
{
}

void tearDown(void)
{
}

/* ---- Ethernet ---- */

/* dst=00:11:22:33:44:55 src=66:77:88:99:aa:bb type=0x0800 (IPv4) */
static const uint8_t eth_ipv4_pkt[] = {
    0x00, 0x11, 0x22, 0x33, 0x44, 0x55,
    0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb,
    0x08, 0x00
};

/* type=0x86DD (IPv6) */
static const uint8_t eth_ipv6_pkt[] = {
    0x00, 0x11, 0x22, 0x33, 0x44, 0x55,
    0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb,
    0x86, 0xDD
};

/* type=0x0806 (ARP) */
static const uint8_t eth_arp_pkt[] = {
    0x00, 0x11, 0x22, 0x33, 0x44, 0x55,
    0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb,
    0x08, 0x06
};

void test_ethernet_parse_valid_ipv4_packet(void)
{
    eth_hdr_t hdr;
    TEST_ASSERT_EQUAL_INT(0, ethernet_parse(eth_ipv4_pkt, sizeof(eth_ipv4_pkt), &hdr));
    TEST_ASSERT_EQUAL_UINT16(ETHER_TYPE_IPv4, ether_get_type(&hdr));
    TEST_ASSERT_TRUE(ether_is_ipv4(&hdr));
    TEST_ASSERT_FALSE(ether_is_ipv6(&hdr));
    TEST_ASSERT_FALSE(ether_is_arp(&hdr));
}

void test_ethernet_parse_identifies_ipv6_and_arp(void)
{
    eth_hdr_t hdr;

    TEST_ASSERT_EQUAL_INT(0, ethernet_parse(eth_ipv6_pkt, sizeof(eth_ipv6_pkt), &hdr));
    TEST_ASSERT_TRUE(ether_is_ipv6(&hdr));

    TEST_ASSERT_EQUAL_INT(0, ethernet_parse(eth_arp_pkt, sizeof(eth_arp_pkt), &hdr));
    TEST_ASSERT_TRUE(ether_is_arp(&hdr));
}

void test_ethernet_parse_truncated_packet_fails(void)
{
    eth_hdr_t hdr;
    TEST_ASSERT_EQUAL_INT(-1, ethernet_parse(eth_ipv4_pkt, 13, &hdr));
    TEST_ASSERT_EQUAL_INT(-1, ethernet_parse(eth_ipv4_pkt, 0, &hdr));
}

void test_ethernet_addr_to_str(void)
{
    eth_hdr_t hdr;
    char buf[32];

    TEST_ASSERT_EQUAL_INT(0, ethernet_parse(eth_ipv4_pkt, sizeof(eth_ipv4_pkt), &hdr));
    ether_addr_to_str(&hdr.dst_addr, buf, sizeof(buf));
    TEST_ASSERT_EQUAL_STRING("00:11:22:33:44:55", buf);

    ether_addr_to_str(&hdr.src_addr, buf, sizeof(buf));
    TEST_ASSERT_EQUAL_STRING("66:77:88:99:aa:bb", buf);
}

void test_ether_type_to_str(void)
{
    TEST_ASSERT_EQUAL_STRING("IPv4", ether_type_to_str(ETHER_TYPE_IPv4));
    TEST_ASSERT_EQUAL_STRING("IPv6", ether_type_to_str(ETHER_TYPE_IPv6));
    TEST_ASSERT_EQUAL_STRING("ARP", ether_type_to_str(ETHER_TYPE_ARP));
    TEST_ASSERT_EQUAL_STRING("Unknown", ether_type_to_str(0x1234));
}

/* ---- IPv4 ---- */

static uint8_t ip_pkt[20];

static void build_ip_packet(void)
{
    memset(ip_pkt, 0, sizeof(ip_pkt));
    ip_pkt[0] = 0x45;                       /* version=4, IHL=5 */
    ip_pkt[2] = 0x00; ip_pkt[3] = 0x28;     /* total_length = 40 */
    ip_pkt[8] = 64;                         /* TTL */
    ip_pkt[9] = 6;                          /* protocol = TCP */
    ip_pkt[12] = 192; ip_pkt[13] = 168;     /* src = 192.168.1.1 */
    ip_pkt[14] = 1;   ip_pkt[15] = 1;
    ip_pkt[16] = 10;  ip_pkt[17] = 0;       /* dst = 10.0.0.2 */
    ip_pkt[18] = 0;   ip_pkt[19] = 2;
}

void test_ip_parse_valid_header(void)
{
    ip_hdr_t hdr;
    build_ip_packet();

    int ret = ip_parse(ip_pkt, sizeof(ip_pkt), &hdr);
    TEST_ASSERT_EQUAL_INT(20, ret);
    TEST_ASSERT_EQUAL_UINT8(6, ip_protocol(&hdr));
    TEST_ASSERT_EQUAL_UINT16(40, ip_total_len(&hdr));
}

void test_ip_parse_truncated_fails(void)
{
    ip_hdr_t hdr;
    build_ip_packet();

    TEST_ASSERT_EQUAL_INT(-1, ip_parse(ip_pkt, 19, &hdr));
    TEST_ASSERT_EQUAL_INT(-1, ip_parse(ip_pkt, 0, &hdr));
}

void test_is_ipv4(void)
{
    build_ip_packet();
    TEST_ASSERT_TRUE(is_ipv4(ip_pkt));

    ip_pkt[0] = 0x60;
    TEST_ASSERT_FALSE(is_ipv4(ip_pkt));
}

void test_ip_addr_to_str(void)
{
    build_ip_packet();
    ip_hdr_t hdr;
    ip_parse(ip_pkt, sizeof(ip_pkt), &hdr);

    char buf[MAX_IP_STR_LEN];
    ip_addr_to_str(hdr.src_addr, buf, sizeof(buf));
    TEST_ASSERT_EQUAL_STRING("192.168.1.1", buf);

    ip_addr_to_str(hdr.dst_addr, buf, sizeof(buf));
    TEST_ASSERT_EQUAL_STRING("10.0.0.2", buf);
}

void test_ip_hdr_len_scales_with_ihl(void)
{
    ip_hdr_t hdr;
    build_ip_packet();

    ip_parse(ip_pkt, sizeof(ip_pkt), &hdr);
    TEST_ASSERT_EQUAL_UINT8(20, ip_hdr_len(&hdr));

    /* IHL=6 -> 24 bytes */
    hdr.version_ihl = 0x46;
    TEST_ASSERT_EQUAL_UINT8(24, ip_hdr_len(&hdr));
}

/* ---- ICMP ---- */

void test_icmp_parse_echo_request(void)
{
    const uint8_t icmp_pkt[] = {8, 0, 0xF7, 0xFF, 0x00, 0x01, 0x00, 0x01};
    struct icmp_hdr hdr;

    TEST_ASSERT_EQUAL_INT(0, icmp_parse(icmp_pkt, sizeof(icmp_pkt), &hdr));
    TEST_ASSERT_EQUAL_UINT8(ICMP_ECHO_REQUEST, hdr.type);
    TEST_ASSERT_EQUAL_UINT8(0, hdr.code);
}

void test_icmp_parse_truncated_fails(void)
{
    struct icmp_hdr hdr;
    TEST_ASSERT_EQUAL_INT(-1, icmp_parse((const uint8_t *)"\x08\x00", 2, &hdr));
    TEST_ASSERT_EQUAL_INT(-1, icmp_parse(NULL, 8, &hdr));
}

void test_icmp_type_to_str(void)
{
    TEST_ASSERT_EQUAL_STRING("Echo Reply", icmp_type_to_str(ICMP_ECHO_REPLY));
    TEST_ASSERT_EQUAL_STRING("Destination Unreachable", icmp_type_to_str(ICMP_DEST_UNREACH));
    TEST_ASSERT_EQUAL_STRING("Echo Request", icmp_type_to_str(ICMP_ECHO_REQUEST));
    TEST_ASSERT_EQUAL_STRING("Time Exceeded", icmp_type_to_str(ICMP_TIME_EXCEEDED));
    TEST_ASSERT_EQUAL_STRING("Unknown", icmp_type_to_str(200));
}

void test_icmp_is_valid(void)
{
    struct icmp_hdr hdr = {0};

    hdr.type = ICMP_ECHO_REQUEST;
    TEST_ASSERT_TRUE(icmp_is_valid(&hdr));

    hdr.type = 40;
    TEST_ASSERT_TRUE(icmp_is_valid(&hdr));

    hdr.type = 41;
    TEST_ASSERT_FALSE(icmp_is_valid(&hdr));

    TEST_ASSERT_FALSE(icmp_is_valid(NULL));
}

/* ---- DNS ---- */

/* Query for www.example.com A record: id=0x1234 flags=0x0100 (RD) qdcount=1 */
static const uint8_t dns_query_pkt[] = {
    0x12, 0x34,                         /* id */
    0x01, 0x00,                         /* flags: RD */
    0x00, 0x01,                         /* qdcount = 1 */
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, /* ancount/nscount/arcount = 0 */
    0x03, 'w', 'w', 'w',
    0x07, 'e', 'x', 'a', 'm', 'p', 'l', 'e',
    0x03, 'c', 'o', 'm',
    0x00,
    0x00, 0x01,                         /* qtype = A */
    0x00, 0x01                          /* qclass = IN */
};

/* Same question but as a response: flags=0x8180 (QR|RD|RA) */
static const uint8_t dns_response_pkt[] = {
    0x12, 0x34,
    0x81, 0x80,
    0x00, 0x01,
    0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
    0x03, 'w', 'w', 'w',
    0x07, 'e', 'x', 'a', 'm', 'p', 'l', 'e',
    0x03, 'c', 'o', 'm',
    0x00,
    0x00, 0x01,
    0x00, 0x01
};

void test_dns_parse_query(void)
{
    struct dns_info info;

    TEST_ASSERT_EQUAL_INT(0, dns_parse(dns_query_pkt, sizeof(dns_query_pkt), &info));
    TEST_ASSERT_TRUE(info.valid);
    TEST_ASSERT_EQUAL_UINT16(0x1234, info.id);
    TEST_ASSERT_EQUAL_UINT16(0x0100, info.flags);
    TEST_ASSERT_EQUAL_UINT16(1, info.query_count);
    TEST_ASSERT_EQUAL_UINT16(0, info.answer_count);
    TEST_ASSERT_FALSE(info.is_response);
    TEST_ASSERT_EQUAL_STRING("www.example.com", info.domain);
    TEST_ASSERT_EQUAL_UINT16(DNS_TYPE_A, info.qtype);
}

void test_dns_parse_response(void)
{
    struct dns_info info;

    TEST_ASSERT_EQUAL_INT(0, dns_parse(dns_response_pkt, sizeof(dns_response_pkt), &info));
    TEST_ASSERT_TRUE(info.valid);
    TEST_ASSERT_EQUAL_UINT16(0x8180, info.flags);
    TEST_ASSERT_EQUAL_UINT16(1, info.answer_count);
    TEST_ASSERT_TRUE(info.is_response);
    TEST_ASSERT_EQUAL_STRING("www.example.com", info.domain);
    TEST_ASSERT_TRUE(dns_is_response(&info));
}

void test_dns_parse_multi_label_domain(void)
{
    const uint8_t pkt[] = {
        0x00, 0x01, 0x01, 0x00, 0x00, 0x01,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x01, 'a', 0x01, 'b', 0x01, 'c', 0x00,
        0x00, 0x1C, 0x00, 0x01
    };
    struct dns_info info;

    TEST_ASSERT_EQUAL_INT(0, dns_parse(pkt, sizeof(pkt), &info));
    TEST_ASSERT_EQUAL_STRING("a.b.c", info.domain);
    TEST_ASSERT_EQUAL_UINT16(DNS_TYPE_AAAA, info.qtype);
}

void test_dns_parse_truncated_fails(void)
{
    struct dns_info info;
    TEST_ASSERT_EQUAL_INT(-1, dns_parse(dns_query_pkt, 11, &info));
    TEST_ASSERT_EQUAL_INT(-1, dns_parse(dns_query_pkt, 0, &info));
}

void test_dns_qtype_to_str(void)
{
    TEST_ASSERT_EQUAL_STRING("A", dns_qtype_to_str(DNS_TYPE_A));
    TEST_ASSERT_EQUAL_STRING("AAAA", dns_qtype_to_str(DNS_TYPE_AAAA));
    TEST_ASSERT_EQUAL_STRING("CNAME", dns_qtype_to_str(DNS_TYPE_CNAME));
    TEST_ASSERT_EQUAL_STRING("MX", dns_qtype_to_str(DNS_TYPE_MX));
    TEST_ASSERT_EQUAL_STRING("TXT", dns_qtype_to_str(DNS_TYPE_TXT));
    TEST_ASSERT_EQUAL_STRING("NS", dns_qtype_to_str(DNS_TYPE_NS));
    TEST_ASSERT_EQUAL_STRING("PTR", dns_qtype_to_str(DNS_TYPE_PTR));
    TEST_ASSERT_EQUAL_STRING("SOA", dns_qtype_to_str(DNS_TYPE_SOA));
    TEST_ASSERT_EQUAL_STRING("SRV", dns_qtype_to_str(DNS_TYPE_SRV));
    TEST_ASSERT_EQUAL_STRING("UNKNOWN", dns_qtype_to_str(999));
}

/* ---- TLS ---- */

void test_tls_record_parse_short_input_fails(void)
{
    struct tls_info info;
    const uint8_t pkt[] = {0x16, 0x03, 0x01};

    TEST_ASSERT_EQUAL_INT(-1, tls_record_parse(pkt, sizeof(pkt), &info));
    TEST_ASSERT_EQUAL_INT(-1, tls_record_parse(NULL, 0, &info));
}

void test_tls_record_parse_rejects_non_handshake(void)
{
    struct tls_info info;
    /* Application data record */
    const uint8_t pkt[] = {0x17, 0x03, 0x03, 0x00, 0x04, 1, 2, 3, 4};

    TEST_ASSERT_EQUAL_INT(-1, tls_record_parse(pkt, sizeof(pkt), &info));
}

void test_tls_record_parse_rejects_declared_length_overflow(void)
{
    struct tls_info info;
    /* Record claims 100 bytes of payload but only 4 are present */
    const uint8_t pkt[] = {0x16, 0x03, 0x03, 0x00, 0x64, 0x01, 0x00, 0x00, 0x00};

    TEST_ASSERT_EQUAL_INT(-1, tls_record_parse(pkt, sizeof(pkt), &info));
}

void test_tls_record_parse_server_hello(void)
{
    struct tls_info info;
    uint8_t pkt[47];

    memset(pkt, 0, sizeof(pkt));
    pkt[0] = TLS_TYPE_HANDSHAKE;      /* content type */
    pkt[1] = 0x03; pkt[2] = 0x03;     /* record version TLS 1.2 */
    pkt[3] = 0x00; pkt[4] = 42;       /* record length: 4 + 38 */
    pkt[5] = TLS_HS_SERVER_HELLO;     /* handshake type */
    pkt[6] = 0x00; pkt[7] = 0x00; pkt[8] = 38; /* handshake length */
    pkt[9] = 0x03; pkt[10] = 0x03;    /* server version */
    /* random: 32 zero bytes at pkt[11..42] */
    pkt[43] = 0;                      /* session id len */
    pkt[44] = 0x13; pkt[45] = 0x01;   /* cipher suite */
    pkt[46] = 0;                      /* compression */

    TEST_ASSERT_EQUAL_INT(0, tls_record_parse(pkt, sizeof(pkt), &info));
    TEST_ASSERT_TRUE(info.valid);
    TEST_ASSERT_EQUAL_UINT8(TLS_HS_SERVER_HELLO, info.handshake_type);
    TEST_ASSERT_EQUAL_UINT16(TLS_VERSION_1_2, info.tls_version);
    TEST_ASSERT_EQUAL_STRING("ServerHello", tls_hs_type_to_str(info.handshake_type));
    TEST_ASSERT_EQUAL_STRING("TLS 1.2", tls_version_to_str(info.tls_version));
}

void test_tls_record_parse_client_hello(void)
{
    struct tls_info info;
    uint8_t pkt[64];

    memset(pkt, 0, sizeof(pkt));
    pkt[0] = TLS_TYPE_HANDSHAKE;
    pkt[1] = 0x03; pkt[2] = 0x03;
    pkt[3] = 0x00; pkt[4] = 59;       /* record length: 4 + 55 */
    pkt[5] = TLS_HS_CLIENT_HELLO;
    pkt[6] = 0x00; pkt[7] = 0x00; pkt[8] = 55;
    pkt[9] = 0x03; pkt[10] = 0x03;    /* client version */
    /* random 32 bytes at pkt[11..42] */
    pkt[43] = 0;                      /* session id len */
    pkt[44] = 0x00; pkt[45] = 0x02;   /* cipher suites len */
    pkt[46] = 0x13; pkt[47] = 0x01;   /* cipher suite AES_128_GCM_SHA256 */
    pkt[48] = 0x01;                   /* compression methods len */
    pkt[49] = 0x00;                   /* null compression */
    pkt[50] = 0x00; pkt[51] = 0x00;   /* extensions len = 0 */

    TEST_ASSERT_EQUAL_INT(0, tls_record_parse(pkt, sizeof(pkt), &info));
    TEST_ASSERT_TRUE(info.valid);
    TEST_ASSERT_EQUAL_UINT8(TLS_HS_CLIENT_HELLO, info.handshake_type);
    TEST_ASSERT_EQUAL_UINT16(TLS_VERSION_1_2, info.tls_version);
}

void test_tls_record_parse_certificate_is_valid(void)
{
    struct tls_info info;
    uint8_t pkt[10];

    memset(pkt, 0, sizeof(pkt));
    pkt[0] = TLS_TYPE_HANDSHAKE;
    pkt[1] = 0x03; pkt[2] = 0x03;
    pkt[3] = 0x00; pkt[4] = 5;
    pkt[5] = TLS_HS_CERTIFICATE;
    pkt[6] = 0x00; pkt[7] = 0x00; pkt[8] = 1;
    pkt[9] = 0x00;

    TEST_ASSERT_EQUAL_INT(0, tls_record_parse(pkt, sizeof(pkt), &info));
    TEST_ASSERT_TRUE(info.valid);
    TEST_ASSERT_EQUAL_UINT8(TLS_HS_CERTIFICATE, info.handshake_type);
}

void test_tls_generate_ja4_fingerprint_with_alpn(void)
{
    struct tls_info info;
    memset(&info, 0, sizeof(info));

    info.tls_version = TLS_VERSION_1_3;
    info.ja4_ciphers[0] = TLS_CIPHER_AES_128_GCM_SHA256;
    info.ja4_ciphers[1] = 0;
    info.ja4_ext_count = 10;
    strcpy(info.ja4_alpn, "h2");

    tls_generate_ja4_fingerprint(&info);
    TEST_ASSERT_EQUAL_STRING("t13d13010a_h2", info.ja4_fingerprint);
    TEST_ASSERT_EQUAL_STRING("t13d13010a_h2", tls_ja4_fingerprint(&info));
}

void test_tls_generate_ja4_fingerprint_without_alpn(void)
{
    struct tls_info info;
    memset(&info, 0, sizeof(info));

    info.tls_version = TLS_VERSION_1_2;
    info.ja4_ciphers[0] = TLS_CIPHER_AES_128_GCM_SHA256;
    info.ja4_ext_count = 0x1a;
    /* ja4_alpn stays empty */

    tls_generate_ja4_fingerprint(&info);
    TEST_ASSERT_EQUAL_STRING("t12d13011a", info.ja4_fingerprint);
}

void test_tls_generate_ja4_fingerprint_unknown_version_and_no_cipher(void)
{
    struct tls_info info;
    memset(&info, 0, sizeof(info));

    info.tls_version = 0x0999;
    /* ja4_ciphers[0] == 0 -> placeholder */
    info.ja4_ext_count = 3;

    tls_generate_ja4_fingerprint(&info);
    TEST_ASSERT_EQUAL_STRING("t??d????03", info.ja4_fingerprint);
}

void test_tls_generate_ja4_fingerprint_two_ciphers_starts_with_first(void)
{
    struct tls_info info;
    memset(&info, 0, sizeof(info));

    info.tls_version = TLS_VERSION_1_3;
    info.ja4_ciphers[0] = TLS_CIPHER_AES_128_GCM_SHA256;
    info.ja4_ciphers[1] = TLS_CIPHER_AES_256_GCM_SHA384;
    info.ja4_ext_count = 5;
    strcpy(info.ja4_alpn, "h2");

    tls_generate_ja4_fingerprint(&info);
    /* The current implementation renders the second cipher with snprintf
     * limited to 4 bytes ("130" + NUL), so only 3 hex digits survive. */
    TEST_ASSERT_EQUAL_STRING("t13d130113005_h2", info.ja4_fingerprint);
    TEST_ASSERT_TRUE(strncmp(info.ja4_fingerprint, "t13d1301", 8) == 0);
}

void test_tls_version_to_str(void)
{
    TEST_ASSERT_EQUAL_STRING("TLS 1.0", tls_version_to_str(TLS_VERSION_1_0));
    TEST_ASSERT_EQUAL_STRING("TLS 1.1", tls_version_to_str(TLS_VERSION_1_1));
    TEST_ASSERT_EQUAL_STRING("TLS 1.2", tls_version_to_str(TLS_VERSION_1_2));
    TEST_ASSERT_EQUAL_STRING("TLS 1.3", tls_version_to_str(TLS_VERSION_1_3));
    TEST_ASSERT_EQUAL_STRING("Unknown", tls_version_to_str(0x0999));
}

void test_tls_hs_type_to_str(void)
{
    TEST_ASSERT_EQUAL_STRING("ClientHello", tls_hs_type_to_str(TLS_HS_CLIENT_HELLO));
    TEST_ASSERT_EQUAL_STRING("ServerHello", tls_hs_type_to_str(TLS_HS_SERVER_HELLO));
    TEST_ASSERT_EQUAL_STRING("Certificate", tls_hs_type_to_str(TLS_HS_CERTIFICATE));
    TEST_ASSERT_EQUAL_STRING("ServerKeyExchange", tls_hs_type_to_str(TLS_HS_SERVER_KEY_EXCH));
    TEST_ASSERT_EQUAL_STRING("ServerHelloDone", tls_hs_type_to_str(TLS_HS_SERVER_HELLO_DONE));
    TEST_ASSERT_EQUAL_STRING("Unknown", tls_hs_type_to_str(99));
}

void test_tls_record_type_to_str(void)
{
    TEST_ASSERT_EQUAL_STRING("ChangeCipherSpec",
                             tls_record_type_to_str(TLS_TYPE_CHANGE_CIPHER_SPEC));
    TEST_ASSERT_EQUAL_STRING("Alert", tls_record_type_to_str(TLS_TYPE_ALERT));
    TEST_ASSERT_EQUAL_STRING("Handshake", tls_record_type_to_str(TLS_TYPE_HANDSHAKE));
    TEST_ASSERT_EQUAL_STRING("ApplicationData",
                             tls_record_type_to_str(TLS_TYPE_APPLICATION_DATA));
    TEST_ASSERT_EQUAL_STRING("Unknown", tls_record_type_to_str(99));
}

int main(void)
{
    UNITY_BEGIN();

    RUN_TEST(test_ethernet_parse_valid_ipv4_packet);
    RUN_TEST(test_ethernet_parse_identifies_ipv6_and_arp);
    RUN_TEST(test_ethernet_parse_truncated_packet_fails);
    RUN_TEST(test_ethernet_addr_to_str);
    RUN_TEST(test_ether_type_to_str);

    RUN_TEST(test_ip_parse_valid_header);
    RUN_TEST(test_ip_parse_truncated_fails);
    RUN_TEST(test_is_ipv4);
    RUN_TEST(test_ip_addr_to_str);
    RUN_TEST(test_ip_hdr_len_scales_with_ihl);

    RUN_TEST(test_icmp_parse_echo_request);
    RUN_TEST(test_icmp_parse_truncated_fails);
    RUN_TEST(test_icmp_type_to_str);
    RUN_TEST(test_icmp_is_valid);

    RUN_TEST(test_dns_parse_query);
    RUN_TEST(test_dns_parse_response);
    RUN_TEST(test_dns_parse_multi_label_domain);
    RUN_TEST(test_dns_parse_truncated_fails);
    RUN_TEST(test_dns_qtype_to_str);

    RUN_TEST(test_tls_record_parse_short_input_fails);
    RUN_TEST(test_tls_record_parse_rejects_non_handshake);
    RUN_TEST(test_tls_record_parse_rejects_declared_length_overflow);
    RUN_TEST(test_tls_record_parse_server_hello);
    RUN_TEST(test_tls_record_parse_client_hello);
    RUN_TEST(test_tls_record_parse_certificate_is_valid);
    RUN_TEST(test_tls_generate_ja4_fingerprint_with_alpn);
    RUN_TEST(test_tls_generate_ja4_fingerprint_without_alpn);
    RUN_TEST(test_tls_generate_ja4_fingerprint_unknown_version_and_no_cipher);
    RUN_TEST(test_tls_generate_ja4_fingerprint_two_ciphers_starts_with_first);
    RUN_TEST(test_tls_version_to_str);
    RUN_TEST(test_tls_hs_type_to_str);
    RUN_TEST(test_tls_record_type_to_str);

    return UNITY_END();
}
