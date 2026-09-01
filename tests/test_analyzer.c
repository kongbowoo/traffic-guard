#include "unity.h"
#include "analyzer/flow_table.h"
#include "analyzer/ip_table.h"
#include "analyzer/fingerprint_table.h"
#include "analyzer/geolocation.h"
#include <string.h>
#include <stdlib.h>

void setUp(void)
{
}

void tearDown(void)
{
}

/* ---- Flow table ---- */

static struct flow_key make_key(uint32_t src, uint32_t dst,
                                uint16_t sport, uint16_t dport, uint8_t proto)
{
    struct flow_key key;
    key.src_ip = src;
    key.dst_ip = dst;
    key.src_port = sport;
    key.dst_port = dport;
    key.protocol = proto;
    return key;
}

void test_flow_table_init(void)
{
    struct flow_table *t = flow_table_init(64);

    TEST_ASSERT_NOT_NULL(t);
    TEST_ASSERT_EQUAL_UINT32(64, flow_table_size(t));
    TEST_ASSERT_EQUAL_UINT32(0, flow_table_count(t));

    flow_table_destroy(t);
}

void test_flow_table_lookup_creates_entry(void)
{
    struct flow_table *t = flow_table_init(64);
    struct flow_key key = make_key(0x0A000001, 0x0A000002, 1234, 80, 6);

    struct flow_entry *e = flow_table_lookup(t, &key);
    TEST_ASSERT_NOT_NULL(e);
    TEST_ASSERT_EQUAL_UINT32(0x0A000001, e->key.src_ip);
    TEST_ASSERT_EQUAL_UINT16(80, e->key.dst_port);
    TEST_ASSERT_EQUAL_UINT8(6, e->key.protocol);
    TEST_ASSERT_EQUAL_UINT64(0, e->packet_count);
    TEST_ASSERT_EQUAL_UINT64(0, e->byte_count);
    TEST_ASSERT_EQUAL_UINT32(1, flow_table_count(t));

    flow_table_destroy(t);
}

void test_flow_table_lookup_same_key_returns_same_entry(void)
{
    struct flow_table *t = flow_table_init(64);
    struct flow_key key = make_key(0x0A000001, 0x0A000002, 1234, 80, 6);

    struct flow_entry *e1 = flow_table_lookup(t, &key);
    struct flow_entry *e2 = flow_table_lookup(t, &key);

    TEST_ASSERT_EQUAL_PTR(e1, e2);
    TEST_ASSERT_EQUAL_UINT32(1, flow_table_count(t));

    flow_table_destroy(t);
}

void test_flow_table_lookup_different_keys_create_separate_entries(void)
{
    struct flow_table *t = flow_table_init(64);
    struct flow_key k1 = make_key(0x0A000001, 0x0A000002, 1234, 80, 6);
    struct flow_key k2 = make_key(0x0A000001, 0x0A000002, 1234, 443, 6);
    struct flow_key k3 = make_key(0x0A000001, 0x0A000002, 1234, 80, 17);

    flow_table_lookup(t, &k1);
    flow_table_lookup(t, &k2);
    flow_table_lookup(t, &k3);

    TEST_ASSERT_EQUAL_UINT32(3, flow_table_count(t));

    flow_table_destroy(t);
}

void test_flow_table_update_accumulates(void)
{
    struct flow_table *t = flow_table_init(64);
    struct flow_key key = make_key(1, 2, 10, 20, 6);
    struct flow_entry *e = flow_table_lookup(t, &key);

    flow_table_update(e, 100);
    flow_table_update(e, 200);
    flow_table_update(e, 50);

    TEST_ASSERT_EQUAL_UINT64(3, e->packet_count);
    TEST_ASSERT_EQUAL_UINT64(350, e->byte_count);

    flow_table_destroy(t);
}

void test_flow_table_get_top_orders_by_packet_count(void)
{
    struct flow_table *t = flow_table_init(64);
    struct flow_entry *top[3];
    struct flow_key ka = make_key(1, 2, 10, 20, 6);
    struct flow_key kb = make_key(3, 4, 30, 40, 6);
    struct flow_key kc = make_key(5, 6, 50, 60, 6);

    struct flow_entry *ea = flow_table_lookup(t, &ka);
    struct flow_entry *eb = flow_table_lookup(t, &kb);
    struct flow_entry *ec = flow_table_lookup(t, &kc);

    flow_table_update(ea, 10);               /* 1 packet */
    flow_table_update(eb, 10);
    flow_table_update(eb, 10);               /* 2 packets */
    flow_table_update(ec, 10);
    flow_table_update(ec, 10);
    flow_table_update(ec, 10);               /* 3 packets */

    flow_table_get_top(t, top, 3);
    TEST_ASSERT_EQUAL_PTR(ec, top[0]);
    TEST_ASSERT_EQUAL_PTR(eb, top[1]);
    TEST_ASSERT_EQUAL_PTR(ea, top[2]);
}

void test_flow_table_get_top_with_fewer_entries_than_n(void)
{
    struct flow_table *t = flow_table_init(64);
    struct flow_entry *top[5];
    struct flow_key ka = make_key(1, 2, 10, 20, 6);

    flow_table_update(flow_table_lookup(t, &ka), 10);

    flow_table_get_top(t, top, 5);
    TEST_ASSERT_NOT_NULL(top[0]);
    for (uint32_t i = 1; i < 5; i++) {
        TEST_ASSERT_NULL(top[i]);
    }

    flow_table_destroy(t);
}

void test_flow_table_null_safety(void)
{
    struct flow_key key = make_key(1, 2, 10, 20, 6);

    TEST_ASSERT_NULL(flow_table_lookup(NULL, &key));
    TEST_ASSERT_NULL(flow_table_lookup(NULL, NULL));
    TEST_ASSERT_EQUAL_UINT32(0, flow_table_count(NULL));
    TEST_ASSERT_EQUAL_UINT32(0, flow_table_size(NULL));
    flow_table_update(NULL, 100);
    flow_table_destroy(NULL);
}

/* ---- IP table ---- */

void test_ip_table_init_preserves_type(void)
{
    struct ip_table *src = ip_table_init(64, IP_TYPE_SOURCE);
    struct ip_table *dst = ip_table_init(64, IP_TYPE_DESTINATION);

    TEST_ASSERT_NOT_NULL(src);
    TEST_ASSERT_NOT_NULL(dst);
    TEST_ASSERT_EQUAL_INT(IP_TYPE_SOURCE, ip_table_type(src));
    TEST_ASSERT_EQUAL_INT(IP_TYPE_DESTINATION, ip_table_type(dst));
    TEST_ASSERT_EQUAL_UINT32(64, ip_table_size(src));
    TEST_ASSERT_EQUAL_UINT32(0, ip_table_count(src));

    ip_table_destroy(src);
    ip_table_destroy(dst);
}

void test_ip_table_lookup_and_update(void)
{
    struct ip_table *t = ip_table_init(64, IP_TYPE_SOURCE);
    uint32_t ip = 0xC0A80101; /* 192.168.1.1 */

    struct ip_entry *e1 = ip_table_lookup(t, ip);
    TEST_ASSERT_NOT_NULL(e1);
    TEST_ASSERT_EQUAL_UINT32(ip, e1->ip);
    TEST_ASSERT_EQUAL_UINT32(1, ip_table_count(t));

    /* Same IP returns the same entry */
    struct ip_entry *e2 = ip_table_lookup(t, ip);
    TEST_ASSERT_EQUAL_PTR(e1, e2);
    TEST_ASSERT_EQUAL_UINT32(1, ip_table_count(t));

    ip_table_update(e1, 500);
    ip_table_update(e1, 500);
    TEST_ASSERT_EQUAL_UINT64(2, e1->packet_count);
    TEST_ASSERT_EQUAL_UINT64(1000, e1->byte_count);

    ip_table_destroy(t);
}

void test_ip_table_get_top(void)
{
    struct ip_table *t = ip_table_init(64, IP_TYPE_DESTINATION);
    struct ip_entry *top[3];

    struct ip_entry *a = ip_table_lookup(t, 0x01000001);
    struct ip_entry *b = ip_table_lookup(t, 0x02000002);
    struct ip_entry *c = ip_table_lookup(t, 0x03000003);

    ip_table_update(a, 10);
    ip_table_update(b, 10);
    ip_table_update(b, 10);
    ip_table_update(c, 10);
    ip_table_update(c, 10);
    ip_table_update(c, 10);

    ip_table_get_top(t, top, 3);
    TEST_ASSERT_EQUAL_PTR(c, top[0]);
    TEST_ASSERT_EQUAL_PTR(b, top[1]);
    TEST_ASSERT_EQUAL_PTR(a, top[2]);

    ip_table_destroy(t);
}

void test_ip_table_null_safety(void)
{
    TEST_ASSERT_NULL(ip_table_lookup(NULL, 1));
    TEST_ASSERT_EQUAL_UINT32(0, ip_table_count(NULL));
    TEST_ASSERT_EQUAL_UINT32(0, ip_table_size(NULL));
    ip_table_update(NULL, 10);
    ip_table_destroy(NULL);
}

/* ---- Fingerprint table ---- */

void test_fingerprint_table_lookup_creates_entry(void)
{
    struct fingerprint_table *t = fingerprint_table_init(64);
    const char *fp = "t13d13010a_h2";

    struct fingerprint_entry *e = fingerprint_table_lookup(t, fp);
    TEST_ASSERT_NOT_NULL(e);
    TEST_ASSERT_EQUAL_STRING(fp, e->fingerprint);
    TEST_ASSERT_EQUAL_UINT64(0, e->packet_count);
    TEST_ASSERT_EQUAL_UINT32(1, fingerprint_table_count(t));

    fingerprint_table_destroy(t);
}

void test_fingerprint_table_same_fingerprint_returns_same_entry(void)
{
    struct fingerprint_table *t = fingerprint_table_init(64);
    const char *fp = "t13d13010a_h2";

    struct fingerprint_entry *e1 = fingerprint_table_lookup(t, fp);
    struct fingerprint_entry *e2 = fingerprint_table_lookup(t, "t13d13010a_h2");

    TEST_ASSERT_EQUAL_PTR(e1, e2);
    TEST_ASSERT_EQUAL_UINT32(1, fingerprint_table_count(t));

    fingerprint_table_destroy(t);
}

void test_fingerprint_table_update_counts(void)
{
    struct fingerprint_table *t = fingerprint_table_init(64);

    struct fingerprint_entry *e = fingerprint_table_lookup(t, "t12d13011a");
    fingerprint_table_update(e);
    fingerprint_table_update(e);
    fingerprint_table_update(e);

    TEST_ASSERT_EQUAL_UINT64(3, e->packet_count);

    fingerprint_table_destroy(t);
}

void test_fingerprint_table_get_top(void)
{
    struct fingerprint_table *t = fingerprint_table_init(64);
    struct fingerprint_entry *top[3];

    struct fingerprint_entry *a = fingerprint_table_lookup(t, "fp-a");
    struct fingerprint_entry *b = fingerprint_table_lookup(t, "fp-b");
    struct fingerprint_entry *c = fingerprint_table_lookup(t, "fp-c");

    fingerprint_table_update(a);
    fingerprint_table_update(b);
    fingerprint_table_update(b);
    fingerprint_table_update(c);
    fingerprint_table_update(c);
    fingerprint_table_update(c);

    fingerprint_table_get_top(t, top, 3);
    TEST_ASSERT_EQUAL_PTR(c, top[0]);
    TEST_ASSERT_EQUAL_PTR(b, top[1]);
    TEST_ASSERT_EQUAL_PTR(a, top[2]);

    fingerprint_table_destroy(t);
}

void test_fingerprint_table_null_safety(void)
{
    TEST_ASSERT_NULL(fingerprint_table_lookup(NULL, "fp"));
    TEST_ASSERT_NULL(fingerprint_table_lookup(NULL, NULL));
    TEST_ASSERT_EQUAL_UINT32(0, fingerprint_table_count(NULL));
    TEST_ASSERT_EQUAL_UINT32(0, fingerprint_table_size(NULL));
    fingerprint_table_update(NULL);
    fingerprint_table_destroy(NULL);
}

/* ---- Geolocation ---- */

void test_geo_db_init_loads_builtin_data(void)
{
    struct geo_db *db = geo_db_init();

    TEST_ASSERT_NOT_NULL(db);
    TEST_ASSERT_TRUE(geo_db_count(db) > 0);

    geo_db_destroy(db);
}

void test_geo_lookup_country_china(void)
{
    struct geo_db *db = geo_db_init();
    /* 20.0.0.0/8 block is registered as CN */
    TEST_ASSERT_EQUAL_STRING("CN", geo_lookup_country(db, 0x14000000));
    TEST_ASSERT_EQUAL_STRING("CN", geo_lookup_country(db, 0x14FFFFFF));

    geo_db_destroy(db);
}

void test_geo_lookup_country_us(void)
{
    struct geo_db *db = geo_db_init();
    /* 3.0.0.0/8 block is registered as US */
    TEST_ASSERT_EQUAL_STRING("US", geo_lookup_country(db, 0x03000000));

    geo_db_destroy(db);
}

void test_geo_lookup_country_japan_before_canada(void)
{
    struct geo_db *db = geo_db_init();
    /* 36.0.0.0/8 appears both as JP and CA; first match wins */
    TEST_ASSERT_EQUAL_STRING("JP", geo_lookup_country(db, 0x24000000));

    geo_db_destroy(db);
}

void test_geo_lookup_country_germany(void)
{
    struct geo_db *db = geo_db_init();
    TEST_ASSERT_EQUAL_STRING("DE", geo_lookup_country(db, 0x2A000000));

    geo_db_destroy(db);
}

void test_geo_lookup_country_unknown(void)
{
    struct geo_db *db = geo_db_init();
    /* 17.0.0.0 is not covered by any built-in range */
    TEST_ASSERT_EQUAL_STRING("??", geo_lookup_country(db, 0x11000000));
    TEST_ASSERT_EQUAL_STRING("??", geo_lookup_country(NULL, 0x11000000));

    geo_db_destroy(db);
}

void test_geo_lookup_full_record(void)
{
    struct geo_db *db = geo_db_init();
    const struct geo_record *rec = geo_lookup(db, 0x14000000);

    TEST_ASSERT_NOT_NULL(rec);
    TEST_ASSERT_EQUAL_STRING("CN", rec->country_code);
    TEST_ASSERT_EQUAL_UINT32(0x14000000, rec->start_ip);
    TEST_ASSERT_EQUAL_UINT32(0x14FFFFFF, rec->end_ip);

    TEST_ASSERT_NULL(geo_lookup(db, 0x11000000));
    TEST_ASSERT_NULL(geo_lookup(NULL, 0x14000000));

    geo_db_destroy(db);
}

void test_geo_contains(void)
{
    struct geo_db *db = geo_db_init();

    TEST_ASSERT_TRUE(geo_contains(db, 0x03000000));
    TEST_ASSERT_FALSE(geo_contains(db, 0x11000000));
    TEST_ASSERT_FALSE(geo_contains(NULL, 0x03000000));

    geo_db_destroy(db);
}

void test_geo_db_count_null(void)
{
    TEST_ASSERT_EQUAL_UINT32(0, geo_db_count(NULL));
}

int main(void)
{
    UNITY_BEGIN();

    RUN_TEST(test_flow_table_init);
    RUN_TEST(test_flow_table_lookup_creates_entry);
    RUN_TEST(test_flow_table_lookup_same_key_returns_same_entry);
    RUN_TEST(test_flow_table_lookup_different_keys_create_separate_entries);
    RUN_TEST(test_flow_table_update_accumulates);
    RUN_TEST(test_flow_table_get_top_orders_by_packet_count);
    RUN_TEST(test_flow_table_get_top_with_fewer_entries_than_n);
    RUN_TEST(test_flow_table_null_safety);

    RUN_TEST(test_ip_table_init_preserves_type);
    RUN_TEST(test_ip_table_lookup_and_update);
    RUN_TEST(test_ip_table_get_top);
    RUN_TEST(test_ip_table_null_safety);

    RUN_TEST(test_fingerprint_table_lookup_creates_entry);
    RUN_TEST(test_fingerprint_table_same_fingerprint_returns_same_entry);
    RUN_TEST(test_fingerprint_table_update_counts);
    RUN_TEST(test_fingerprint_table_get_top);
    RUN_TEST(test_fingerprint_table_null_safety);

    RUN_TEST(test_geo_db_init_loads_builtin_data);
    RUN_TEST(test_geo_lookup_country_china);
    RUN_TEST(test_geo_lookup_country_us);
    RUN_TEST(test_geo_lookup_country_japan_before_canada);
    RUN_TEST(test_geo_lookup_country_germany);
    RUN_TEST(test_geo_lookup_country_unknown);
    RUN_TEST(test_geo_lookup_full_record);
    RUN_TEST(test_geo_contains);
    RUN_TEST(test_geo_db_count_null);

    return UNITY_END();
}
