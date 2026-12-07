#include "unity.h"
#include "stats/counters.h"
#include "stats/traffic_stats.h"
#include <string.h>
#include <stdlib.h>

void setUp(void)
{
}

void tearDown(void)
{
}

/* ---- Counter registry ---- */

void test_counter_register_creates_new_counter(void)
{
    struct counter_registry *reg = counter_registry_init();

    TEST_ASSERT_NOT_NULL(reg);
    TEST_ASSERT_EQUAL_UINT32(0, counter_registry_count(reg));

    struct counter_entry *e = counter_register(reg, "http");
    TEST_ASSERT_NOT_NULL(e);
    TEST_ASSERT_EQUAL_STRING("http", e->name);
    TEST_ASSERT_EQUAL_UINT64(0, counter_get_packets(e));
    TEST_ASSERT_EQUAL_UINT64(0, counter_get_bytes(e));
    TEST_ASSERT_EQUAL_UINT32(1, counter_registry_count(reg));

    counter_registry_destroy(reg);
}

void test_counter_register_same_name_returns_existing(void)
{
    struct counter_registry *reg = counter_registry_init();

    struct counter_entry *e1 = counter_register(reg, "dns");
    struct counter_entry *e2 = counter_register(reg, "dns");

    TEST_ASSERT_EQUAL_PTR(e1, e2);
    TEST_ASSERT_EQUAL_UINT32(1, counter_registry_count(reg));

    counter_registry_destroy(reg);
}

void test_counter_find(void)
{
    struct counter_registry *reg = counter_registry_init();

    counter_register(reg, "alpha");
    counter_register(reg, "beta");

    TEST_ASSERT_NOT_NULL(counter_find(reg, "alpha"));
    TEST_ASSERT_NOT_NULL(counter_find(reg, "beta"));
    TEST_ASSERT_NULL(counter_find(reg, "gamma"));
    TEST_ASSERT_NULL(counter_find(reg, NULL));
    TEST_ASSERT_NULL(counter_find(NULL, "alpha"));

    counter_registry_destroy(reg);
}

void test_counter_increment(void)
{
    struct counter_registry *reg = counter_registry_init();
    struct counter_entry *e = counter_register(reg, "https");

    counter_inc_packets(e, 10);
    counter_inc_packets(e, 5);
    counter_inc_bytes(e, 1500);
    counter_inc_bytes(e, 2500);

    TEST_ASSERT_EQUAL_UINT64(15, counter_get_packets(e));
    TEST_ASSERT_EQUAL_UINT64(4000, counter_get_bytes(e));

    counter_registry_destroy(reg);
}

void test_counter_null_safety(void)
{
    counter_inc_packets(NULL, 1);
    counter_inc_bytes(NULL, 1);
    TEST_ASSERT_EQUAL_UINT64(0, counter_get_packets(NULL));
    TEST_ASSERT_EQUAL_UINT64(0, counter_get_bytes(NULL));
    TEST_ASSERT_NULL(counter_register(NULL, "x"));
    TEST_ASSERT_EQUAL_UINT32(0, counter_registry_count(NULL));

    counter_registry_destroy(NULL);
}

void test_counter_get_all_returns_null_terminated_array(void)
{
    struct counter_registry *reg = counter_registry_init();

    TEST_ASSERT_NULL(counter_get_all(reg));

    counter_register(reg, "one");
    counter_register(reg, "two");
    counter_register(reg, "three");

    struct counter_entry **all = counter_get_all(reg);
    TEST_ASSERT_NOT_NULL(all);
    TEST_ASSERT_NOT_NULL(all[0]);
    TEST_ASSERT_NOT_NULL(all[1]);
    TEST_ASSERT_NOT_NULL(all[2]);
    TEST_ASSERT_NULL(all[3]);
    TEST_ASSERT_EQUAL_UINT32(3, counter_registry_count(reg));

    free(all);
    counter_registry_destroy(reg);
}

/* ---- Traffic stats ---- */

void test_traffic_stats_init_zeros_all_fields(void)
{
    struct traffic_stats stats;
    memset(&stats, 0xAA, sizeof(stats));

    traffic_stats_init(&stats);
    TEST_ASSERT_EQUAL_UINT64(0, stats.total_packets);
    TEST_ASSERT_EQUAL_UINT64(0, stats.total_bytes);
    TEST_ASSERT_EQUAL_UINT64(0, stats.tcp_packets);
    TEST_ASSERT_EQUAL_UINT64(0, stats.dns_queries);
    TEST_ASSERT_EQUAL_UINT64(0, stats.tls_client_hello);
}

void test_traffic_stats_reset(void)
{
    struct traffic_stats stats;

    traffic_stats_init(&stats);
    traffic_stats_update(&stats, PROTOCOL_TCP, APP_PROTO_HTTP, 100);
    TEST_ASSERT_EQUAL_UINT64(1, stats.total_packets);

    traffic_stats_reset(&stats);
    TEST_ASSERT_EQUAL_UINT64(0, stats.total_packets);
    TEST_ASSERT_EQUAL_UINT64(0, stats.tcp_packets);
    TEST_ASSERT_EQUAL_UINT64(0, stats.http_packets);
}

void test_traffic_stats_update_tcp_http(void)
{
    struct traffic_stats stats;

    traffic_stats_init(&stats);
    traffic_stats_update(&stats, PROTOCOL_TCP, APP_PROTO_HTTP, 150);

    TEST_ASSERT_EQUAL_UINT64(1, stats.total_packets);
    TEST_ASSERT_EQUAL_UINT64(150, stats.total_bytes);
    TEST_ASSERT_EQUAL_UINT64(1, stats.tcp_packets);
    TEST_ASSERT_EQUAL_UINT64(0, stats.udp_packets);
    TEST_ASSERT_EQUAL_UINT64(1, stats.http_packets);
    TEST_ASSERT_EQUAL_UINT64(150, stats.http_bytes);
    TEST_ASSERT_EQUAL_UINT64(0, stats.https_packets);
    TEST_ASSERT_EQUAL_UINT64(0, stats.dns_packets);
}

void test_traffic_stats_update_udp_dns(void)
{
    struct traffic_stats stats;

    traffic_stats_init(&stats);
    traffic_stats_update(&stats, PROTOCOL_UDP, APP_PROTO_DNS, 80);

    TEST_ASSERT_EQUAL_UINT64(1, stats.total_packets);
    TEST_ASSERT_EQUAL_UINT64(80, stats.total_bytes);
    TEST_ASSERT_EQUAL_UINT64(1, stats.udp_packets);
    TEST_ASSERT_EQUAL_UINT64(1, stats.dns_packets);
    TEST_ASSERT_EQUAL_UINT64(80, stats.dns_bytes);
}

void test_traffic_stats_update_tcp_https(void)
{
    struct traffic_stats stats;

    traffic_stats_init(&stats);
    traffic_stats_update(&stats, PROTOCOL_TCP, APP_PROTO_HTTPS, 1200);

    TEST_ASSERT_EQUAL_UINT64(1, stats.tcp_packets);
    TEST_ASSERT_EQUAL_UINT64(1, stats.https_packets);
    TEST_ASSERT_EQUAL_UINT64(1200, stats.https_bytes);
}

void test_traffic_stats_update_icmp(void)
{
    struct traffic_stats stats;

    traffic_stats_init(&stats);
    traffic_stats_update(&stats, PROTOCOL_ICMP, APP_PROTO_ICMP, 64);

    TEST_ASSERT_EQUAL_UINT64(1, stats.icmp_packets);
    TEST_ASSERT_EQUAL_UINT64(64, stats.icmp_bytes);
    TEST_ASSERT_EQUAL_UINT64(1, stats.total_packets);
}

void test_traffic_stats_update_unknown_protocol(void)
{
    struct traffic_stats stats;

    traffic_stats_init(&stats);
    traffic_stats_update(&stats, 99, 0, 32);

    TEST_ASSERT_EQUAL_UINT64(1, stats.other_packets);
    TEST_ASSERT_EQUAL_UINT64(1, stats.total_packets);
    TEST_ASSERT_EQUAL_UINT64(0, stats.tcp_packets);
    TEST_ASSERT_EQUAL_UINT64(0, stats.udp_packets);
    TEST_ASSERT_EQUAL_UINT64(0, stats.icmp_packets);
}

void test_traffic_stats_update_null_stats(void)
{
    /* Must not crash */
    traffic_stats_update(NULL, PROTOCOL_TCP, APP_PROTO_HTTP, 100);
}

void test_calculate_bandwidth(void)
{
    /* 1000 bytes in 1 second = 8000 bits per second */
    TEST_ASSERT_EQUAL_DOUBLE(8000.0, calculate_bandwidth(1000, 1.0));

    /* 1500 bytes in 0.5 seconds = 24000 bps */
    TEST_ASSERT_EQUAL_DOUBLE(24000.0, calculate_bandwidth(1500, 0.5));

    /* Zero or negative time delta yields zero */
    TEST_ASSERT_EQUAL_DOUBLE(0.0, calculate_bandwidth(1000, 0.0));
    TEST_ASSERT_EQUAL_DOUBLE(0.0, calculate_bandwidth(1000, -1.0));
}

void test_traffic_stats_update_tls(void)
{
    struct traffic_stats stats;
    struct tls_info tls;
    memset(&tls, 0, sizeof(tls));

    traffic_stats_init(&stats);

    tls.valid = true;
    tls.handshake_type = TLS_HS_CLIENT_HELLO;
    tls.tls_version = TLS_VERSION_1_2;
    traffic_stats_update_tls(&stats, &tls);

    tls.handshake_type = TLS_HS_SERVER_HELLO;
    tls.tls_version = TLS_VERSION_1_3;
    traffic_stats_update_tls(&stats, &tls);

    TEST_ASSERT_EQUAL_UINT64(1, stats.tls_client_hello);
    TEST_ASSERT_EQUAL_UINT64(1, stats.tls_server_hello);
    TEST_ASSERT_EQUAL_UINT64(1, stats.tls_v1_2);
    TEST_ASSERT_EQUAL_UINT64(1, stats.tls_v1_3);
    TEST_ASSERT_EQUAL_UINT64(0, stats.tls_v1_0);
    TEST_ASSERT_EQUAL_UINT64(0, stats.tls_v1_1);
}

void test_traffic_stats_update_tls_invalid_is_ignored(void)
{
    struct traffic_stats stats;
    struct tls_info tls;
    memset(&tls, 0, sizeof(tls));
    tls.valid = false;
    tls.handshake_type = TLS_HS_CLIENT_HELLO;
    tls.tls_version = TLS_VERSION_1_2;

    traffic_stats_init(&stats);
    traffic_stats_update_tls(&stats, &tls);

    TEST_ASSERT_EQUAL_UINT64(0, stats.tls_client_hello);
    TEST_ASSERT_EQUAL_UINT64(0, stats.tls_v1_2);

    traffic_stats_update_tls(&stats, NULL);
    TEST_ASSERT_EQUAL_UINT64(0, stats.tls_client_hello);
}

void test_traffic_stats_update_dns_queries(void)
{
    struct traffic_stats stats;
    struct dns_info dns;
    memset(&dns, 0, sizeof(dns));

    traffic_stats_init(&stats);

    dns.valid = true;
    dns.is_response = false;
    dns.qtype = DNS_TYPE_A;
    traffic_stats_update_dns(&stats, &dns);

    dns.qtype = DNS_TYPE_AAAA;
    traffic_stats_update_dns(&stats, &dns);

    dns.qtype = DNS_TYPE_CNAME;
    traffic_stats_update_dns(&stats, &dns);

    TEST_ASSERT_EQUAL_UINT64(3, stats.dns_queries);
    TEST_ASSERT_EQUAL_UINT64(1, stats.dns_a_queries);
    TEST_ASSERT_EQUAL_UINT64(1, stats.dns_aaaa_queries);
    TEST_ASSERT_EQUAL_UINT64(1, stats.dns_other_queries);
    TEST_ASSERT_EQUAL_UINT64(0, stats.dns_responses);
}

void test_traffic_stats_update_dns_responses(void)
{
    struct traffic_stats stats;
    struct dns_info dns;
    memset(&dns, 0, sizeof(dns));

    traffic_stats_init(&stats);
    dns.valid = true;
    dns.is_response = true;
    dns.qtype = DNS_TYPE_A;
    traffic_stats_update_dns(&stats, &dns);

    TEST_ASSERT_EQUAL_UINT64(1, stats.dns_responses);
    TEST_ASSERT_EQUAL_UINT64(0, stats.dns_queries);
    TEST_ASSERT_EQUAL_UINT64(0, stats.dns_a_queries);
}

void test_traffic_stats_update_dns_invalid_is_ignored(void)
{
    struct traffic_stats stats;
    struct dns_info dns;
    memset(&dns, 0, sizeof(dns));
    dns.valid = false;

    traffic_stats_init(&stats);
    traffic_stats_update_dns(&stats, &dns);
    traffic_stats_update_dns(&stats, NULL);

    TEST_ASSERT_EQUAL_UINT64(0, stats.dns_queries);
    TEST_ASSERT_EQUAL_UINT64(0, stats.dns_responses);
}

void test_stats_get_protocol_percent(void)
{
    struct traffic_stats stats;

    traffic_stats_init(&stats);
    traffic_stats_update(&stats, PROTOCOL_TCP, 0, 10);
    traffic_stats_update(&stats, PROTOCOL_TCP, 0, 10);
    traffic_stats_update(&stats, PROTOCOL_UDP, 0, 10);
    traffic_stats_update(&stats, PROTOCOL_ICMP, 0, 10);

    TEST_ASSERT_EQUAL_DOUBLE(50.0, stats_get_protocol_percent(&stats, PROTOCOL_TCP));
    TEST_ASSERT_EQUAL_DOUBLE(25.0, stats_get_protocol_percent(&stats, PROTOCOL_UDP));
    TEST_ASSERT_EQUAL_DOUBLE(25.0, stats_get_protocol_percent(&stats, PROTOCOL_ICMP));
}

void test_stats_get_protocol_percent_zero_total(void)
{
    struct traffic_stats stats;
    traffic_stats_init(&stats);

    TEST_ASSERT_EQUAL_DOUBLE(0.0, stats_get_protocol_percent(&stats, PROTOCOL_TCP));
    TEST_ASSERT_EQUAL_DOUBLE(0.0, stats_get_protocol_percent(NULL, PROTOCOL_TCP));
}

void test_stats_get_protocol_percent_unknown_protocol(void)
{
    struct traffic_stats stats;
    traffic_stats_init(&stats);
    traffic_stats_update(&stats, PROTOCOL_TCP, 0, 10);

    TEST_ASSERT_EQUAL_DOUBLE(0.0, stats_get_protocol_percent(&stats, 99));
}

void test_stats_get_app_proto_percent(void)
{
    struct traffic_stats stats;

    traffic_stats_init(&stats);
    traffic_stats_update(&stats, PROTOCOL_TCP, APP_PROTO_HTTP, 10);
    traffic_stats_update(&stats, PROTOCOL_UDP, APP_PROTO_DNS, 10);
    traffic_stats_update(&stats, PROTOCOL_TCP, APP_PROTO_HTTPS, 10);
    traffic_stats_update(&stats, PROTOCOL_ICMP, APP_PROTO_UNKNOWN, 10);

    TEST_ASSERT_EQUAL_DOUBLE(25.0, stats_get_app_proto_percent(&stats, APP_PROTO_HTTP));
    TEST_ASSERT_EQUAL_DOUBLE(25.0, stats_get_app_proto_percent(&stats, APP_PROTO_HTTPS));
    TEST_ASSERT_EQUAL_DOUBLE(25.0, stats_get_app_proto_percent(&stats, APP_PROTO_DNS));
    TEST_ASSERT_EQUAL_DOUBLE(0.0, stats_get_app_proto_percent(&stats, APP_PROTO_ICMP));
    TEST_ASSERT_EQUAL_DOUBLE(0.0, stats_get_app_proto_percent(NULL, APP_PROTO_HTTP));
}

int main(void)
{
    UNITY_BEGIN();

    RUN_TEST(test_counter_register_creates_new_counter);
    RUN_TEST(test_counter_register_same_name_returns_existing);
    RUN_TEST(test_counter_find);
    RUN_TEST(test_counter_increment);
    RUN_TEST(test_counter_null_safety);
    RUN_TEST(test_counter_get_all_returns_null_terminated_array);

    RUN_TEST(test_traffic_stats_init_zeros_all_fields);
    RUN_TEST(test_traffic_stats_reset);
    RUN_TEST(test_traffic_stats_update_tcp_http);
    RUN_TEST(test_traffic_stats_update_udp_dns);
    RUN_TEST(test_traffic_stats_update_tcp_https);
    RUN_TEST(test_traffic_stats_update_icmp);
    RUN_TEST(test_traffic_stats_update_unknown_protocol);
    RUN_TEST(test_traffic_stats_update_null_stats);
    RUN_TEST(test_calculate_bandwidth);
    RUN_TEST(test_traffic_stats_update_tls);
    RUN_TEST(test_traffic_stats_update_tls_invalid_is_ignored);
    RUN_TEST(test_traffic_stats_update_dns_queries);
    RUN_TEST(test_traffic_stats_update_dns_responses);
    RUN_TEST(test_traffic_stats_update_dns_invalid_is_ignored);
    RUN_TEST(test_stats_get_protocol_percent);
    RUN_TEST(test_stats_get_protocol_percent_zero_total);
    RUN_TEST(test_stats_get_protocol_percent_unknown_protocol);
    RUN_TEST(test_stats_get_app_proto_percent);

    return UNITY_END();
}
