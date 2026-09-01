#include "unity.h"
#include "core/hash_table.h"
#include "core/types.h"
#include <string.h>
#include <stdlib.h>

void setUp(void)
{
}

void tearDown(void)
{
}

/* ---- Hash table: string keys ---- */

static int count_callback_sum;

static int foreach_count_cb(void *key, void *value, void *user_data)
{
    (void)key;
    (void)value;
    count_callback_sum += 1;
    (void)user_data;
    return 0;
}

static int foreach_abort_cb(void *key, void *value, void *user_data)
{
    (void)key;
    (void)value;
    (void)user_data;
    return 42;
}

void test_hash_table_init_should_return_valid_table(void)
{
    struct hash_table *t = hash_table_init(16, hash_string, compare_string);

    TEST_ASSERT_NOT_NULL(t);
    TEST_ASSERT_EQUAL_UINT32(16, hash_table_size(t));
    TEST_ASSERT_EQUAL_UINT32(0, hash_table_count(t));

    hash_table_destroy(t);
}

void test_hash_table_insert_and_lookup(void)
{
    struct hash_table *t = hash_table_init(16, hash_string, compare_string);

    static int v1 = 1, v2 = 2, v3 = 3;
    TEST_ASSERT_NULL(hash_table_insert(t, "a", &v1));
    TEST_ASSERT_NULL(hash_table_insert(t, "b", &v2));
    TEST_ASSERT_NULL(hash_table_insert(t, "c", &v3));
    TEST_ASSERT_EQUAL_UINT32(3, hash_table_count(t));

    TEST_ASSERT_EQUAL_PTR(&v1, hash_table_lookup(t, "a"));
    TEST_ASSERT_EQUAL_PTR(&v2, hash_table_lookup(t, "b"));
    TEST_ASSERT_EQUAL_PTR(&v3, hash_table_lookup(t, "c"));
    TEST_ASSERT_NULL(hash_table_lookup(t, "missing"));

    hash_table_destroy(t);
}

void test_hash_table_insert_existing_key_replaces_value(void)
{
    struct hash_table *t = hash_table_init(16, hash_string, compare_string);

    static int v1 = 1, v2 = 2;
    TEST_ASSERT_NULL(hash_table_insert(t, "key", &v1));

    /* Re-inserting returns the old value and replaces it */
    void *old = hash_table_insert(t, "key", &v2);
    TEST_ASSERT_EQUAL_PTR(&v1, old);
    TEST_ASSERT_EQUAL_UINT32(1, hash_table_count(t));
    TEST_ASSERT_EQUAL_PTR(&v2, hash_table_lookup(t, "key"));

    hash_table_destroy(t);
}

void test_hash_table_remove(void)
{
    struct hash_table *t = hash_table_init(16, hash_string, compare_string);

    static int v1 = 1;
    hash_table_insert(t, "a", &v1);

    void *removed = hash_table_remove(t, "a");
    TEST_ASSERT_EQUAL_PTR(&v1, removed);
    TEST_ASSERT_EQUAL_UINT32(0, hash_table_count(t));
    TEST_ASSERT_NULL(hash_table_lookup(t, "a"));

    /* Removing again returns NULL */
    TEST_ASSERT_NULL(hash_table_remove(t, "a"));

    hash_table_destroy(t);
}

void test_hash_table_foreach_visits_all_entries(void)
{
    struct hash_table *t = hash_table_init(16, hash_string, compare_string);

    static int v1 = 1, v2 = 2, v3 = 3;
    hash_table_insert(t, "a", &v1);
    hash_table_insert(t, "b", &v2);
    hash_table_insert(t, "c", &v3);

    count_callback_sum = 0;
    TEST_ASSERT_EQUAL_INT(0, hash_table_foreach(t, foreach_count_cb, NULL));
    TEST_ASSERT_EQUAL_INT(3, count_callback_sum);

    hash_table_destroy(t);
}

void test_hash_table_foreach_stops_on_nonzero_return(void)
{
    struct hash_table *t = hash_table_init(16, hash_string, compare_string);

    static int v1 = 1;
    hash_table_insert(t, "a", &v1);

    TEST_ASSERT_EQUAL_INT(42, hash_table_foreach(t, foreach_abort_cb, NULL));

    hash_table_destroy(t);
}

void test_hash_table_get_all(void)
{
    struct hash_table *t = hash_table_init(16, hash_string, compare_string);

    uint32_t count = 0;
    TEST_ASSERT_NULL(hash_table_get_all(t, &count));
    TEST_ASSERT_EQUAL_UINT32(0, count);

    static int v1 = 1, v2 = 2;
    hash_table_insert(t, "a", &v1);
    hash_table_insert(t, "b", &v2);

    struct hash_entry **entries = hash_table_get_all(t, &count);
    TEST_ASSERT_NOT_NULL(entries);
    TEST_ASSERT_EQUAL_UINT32(2, count);
    free(entries);

    hash_table_destroy(t);
}

void test_hash_table_null_safety(void)
{
    TEST_ASSERT_NULL(hash_table_lookup(NULL, "a"));
    TEST_ASSERT_NULL(hash_table_insert(NULL, "a", NULL));
    TEST_ASSERT_NULL(hash_table_remove(NULL, "a"));
    TEST_ASSERT_EQUAL_UINT32(0, hash_table_size(NULL));
    TEST_ASSERT_EQUAL_UINT32(0, hash_table_count(NULL));

    static int v1 = 1;
    struct hash_table *t = hash_table_init(16, hash_string, compare_string);
    TEST_ASSERT_NULL(hash_table_lookup(t, NULL));
    TEST_ASSERT_NULL(hash_table_insert(t, NULL, &v1));
    TEST_ASSERT_NULL(hash_table_remove(t, NULL));
    hash_table_destroy(t);

    /* Destroy with NULL must not crash */
    hash_table_destroy(NULL);
}

/* ---- Hash table: uint32 keys ---- */

void test_hash_table_uint32_keys(void)
{
    struct hash_table *t = hash_table_init(64, hash_uint32, compare_uint32);

    static uint32_t k1 = 100, k2 = 200;
    static int v1 = 1, v2 = 2;
    hash_table_insert(t, &k1, &v1);
    hash_table_insert(t, &k2, &v2);

    TEST_ASSERT_EQUAL_PTR(&v1, hash_table_lookup(t, &k1));
    TEST_ASSERT_EQUAL_PTR(&v2, hash_table_lookup(t, &k2));

    static uint32_t k3 = 300;
    TEST_ASSERT_NULL(hash_table_lookup(t, &k3));

    hash_table_destroy(t);
}

void test_hash_functions_are_stable_and_in_range(void)
{
    uint32_t size = 1024;

    TEST_ASSERT_EQUAL_UINT32(hash_string("hello", size), hash_string("hello", size));
    TEST_ASSERT_TRUE(hash_string("hello", size) < size);
    TEST_ASSERT_TRUE(hash_string("", size) < size);

    uint32_t key = 0xDEADBEEF;
    TEST_ASSERT_EQUAL_UINT32(hash_uint32(&key, size), hash_uint32(&key, size));
    TEST_ASSERT_TRUE(hash_uint32(&key, size) < size);

    TEST_ASSERT_EQUAL_UINT32(hash_bytes("abc", 3, size), hash_bytes("abc", 3, size));
    TEST_ASSERT_TRUE(hash_bytes("abc", 3, size) < size);
}

void test_compare_functions(void)
{
    TEST_ASSERT_EQUAL_INT(0, compare_string("abc", "abc"));
    TEST_ASSERT_TRUE(compare_string("abc", "abd") != 0);

    uint32_t a = 1, b = 1, c = 2;
    TEST_ASSERT_EQUAL_INT(0, compare_uint32(&a, &b));
    TEST_ASSERT_TRUE(compare_uint32(&a, &c) < 0);
    TEST_ASSERT_TRUE(compare_uint32(&c, &a) > 0);

    TEST_ASSERT_EQUAL_INT(0, compare_bytes("xyz", "xyz", 3));
    TEST_ASSERT_TRUE(compare_bytes("xyz", "xyy", 3) != 0);
}

void test_hash_table_destroy_full_frees_keys_and_values(void)
{
    struct hash_table *t = hash_table_init(16, hash_string, compare_string);

    char *key = strdup("dynamic-key");
    char *value = strdup("dynamic-value");
    TEST_ASSERT_NOT_NULL(key);
    TEST_ASSERT_NOT_NULL(value);

    hash_table_insert(t, key, value);
    hash_table_destroy_full(t, free, free);
}

/* ---- Buffer ---- */

void test_buffer_init_should_allocate(void)
{
    struct buffer *buf = buffer_init(16);

    TEST_ASSERT_NOT_NULL(buf);
    TEST_ASSERT_NOT_NULL(buf->data);
    TEST_ASSERT_EQUAL_size_t(0, buffer_size(buf));
    TEST_ASSERT_EQUAL_size_t(16, buf->capacity);

    buffer_destroy(buf);
}

void test_buffer_append_within_capacity(void)
{
    struct buffer *buf = buffer_init(16);
    const uint8_t data[] = {1, 2, 3, 4, 5};

    TEST_ASSERT_EQUAL_INT(RESULT_OK, buffer_append(buf, data, sizeof(data)));
    TEST_ASSERT_EQUAL_size_t(5, buffer_size(buf));
    TEST_ASSERT_EQUAL_MEMORY(data, buffer_data(buf), sizeof(data));

    buffer_destroy(buf);
}

void test_buffer_append_expands_capacity(void)
{
    struct buffer *buf = buffer_init(8);
    uint8_t data[20];

    for (size_t i = 0; i < sizeof(data); i++) {
        data[i] = (uint8_t)i;
    }

    TEST_ASSERT_EQUAL_INT(RESULT_OK, buffer_append(buf, data, sizeof(data)));
    TEST_ASSERT_EQUAL_size_t(20, buffer_size(buf));
    TEST_ASSERT_TRUE(buf->capacity >= 20);
    TEST_ASSERT_EQUAL_MEMORY(data, buffer_data(buf), sizeof(data));

    buffer_destroy(buf);
}

void test_buffer_append_accumulates(void)
{
    struct buffer *buf = buffer_init(16);
    const uint8_t d1[] = {1, 2, 3};
    const uint8_t d2[] = {4, 5};

    TEST_ASSERT_EQUAL_INT(RESULT_OK, buffer_append(buf, d1, sizeof(d1)));
    TEST_ASSERT_EQUAL_INT(RESULT_OK, buffer_append(buf, d2, sizeof(d2)));
    TEST_ASSERT_EQUAL_size_t(5, buffer_size(buf));

    const uint8_t expected[] = {1, 2, 3, 4, 5};
    TEST_ASSERT_EQUAL_MEMORY(expected, buffer_data(buf), sizeof(expected));

    buffer_destroy(buf);
}

void test_buffer_clear_keeps_capacity(void)
{
    struct buffer *buf = buffer_init(16);
    const uint8_t data[] = {1, 2, 3, 4, 5};

    buffer_append(buf, data, sizeof(data));
    buffer_clear(buf);

    TEST_ASSERT_EQUAL_size_t(0, buffer_size(buf));
    TEST_ASSERT_EQUAL_size_t(16, buf->capacity);

    buffer_destroy(buf);
}

void test_buffer_invalid_params(void)
{
    struct buffer *buf = buffer_init(16);
    const uint8_t data[] = {1, 2, 3};

    TEST_ASSERT_EQUAL_INT(RESULT_INVALID_PARAM, buffer_append(NULL, data, sizeof(data)));
    TEST_ASSERT_EQUAL_INT(RESULT_INVALID_PARAM, buffer_append(buf, NULL, sizeof(data)));
    TEST_ASSERT_NULL(buffer_data(NULL));
    TEST_ASSERT_EQUAL_size_t(0, buffer_size(NULL));

    buffer_destroy(buf);
    /* Destroy with NULL must not crash */
    buffer_destroy(NULL);
}

int main(void)
{
    UNITY_BEGIN();

    RUN_TEST(test_hash_table_init_should_return_valid_table);
    RUN_TEST(test_hash_table_insert_and_lookup);
    RUN_TEST(test_hash_table_insert_existing_key_replaces_value);
    RUN_TEST(test_hash_table_remove);
    RUN_TEST(test_hash_table_foreach_visits_all_entries);
    RUN_TEST(test_hash_table_foreach_stops_on_nonzero_return);
    RUN_TEST(test_hash_table_get_all);
    RUN_TEST(test_hash_table_null_safety);
    RUN_TEST(test_hash_table_uint32_keys);
    RUN_TEST(test_hash_functions_are_stable_and_in_range);
    RUN_TEST(test_compare_functions);
    RUN_TEST(test_hash_table_destroy_full_frees_keys_and_values);

    RUN_TEST(test_buffer_init_should_allocate);
    RUN_TEST(test_buffer_append_within_capacity);
    RUN_TEST(test_buffer_append_expands_capacity);
    RUN_TEST(test_buffer_append_accumulates);
    RUN_TEST(test_buffer_clear_keeps_capacity);
    RUN_TEST(test_buffer_invalid_params);

    return UNITY_END();
}
