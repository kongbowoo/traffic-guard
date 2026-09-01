#include "unity.h"
#include "display/formatter.h"
#include <string.h>
#include <arpa/inet.h>

void setUp(void)
{
}

void tearDown(void)
{
}

void test_format_ip(void)
{
    char buf[64];

    /* htonl so the test is independent of host byte order */
    format_ip(htonl(0xC0A80101), buf, sizeof(buf)); /* 192.168.1.1 */
    TEST_ASSERT_EQUAL_STRING("192.168.1.1", buf);

    format_ip(htonl(0x0A000002), buf, sizeof(buf)); /* 10.0.0.2 */
    TEST_ASSERT_EQUAL_STRING("10.0.0.2", buf);

    format_ip(htonl(0x00000000), buf, sizeof(buf));
    TEST_ASSERT_EQUAL_STRING("0.0.0.0", buf);

    format_ip(htonl(0xFFFFFFFF), buf, sizeof(buf));
    TEST_ASSERT_EQUAL_STRING("255.255.255.255", buf);
}

void test_format_bytes_units(void)
{
    char buf[64];

    format_bytes(0, buf, sizeof(buf));
    TEST_ASSERT_EQUAL_STRING("0.00 B", buf);

    format_bytes(500, buf, sizeof(buf));
    TEST_ASSERT_EQUAL_STRING("500.00 B", buf);

    format_bytes(1023, buf, sizeof(buf));
    TEST_ASSERT_EQUAL_STRING("1023.00 B", buf);

    format_bytes(2048, buf, sizeof(buf));
    TEST_ASSERT_EQUAL_STRING("2.00 KB", buf);

    format_bytes(1048576, buf, sizeof(buf));
    TEST_ASSERT_EQUAL_STRING("1.00 MB", buf);

    format_bytes(3ULL * 1024 * 1024 * 1024, buf, sizeof(buf));
    TEST_ASSERT_EQUAL_STRING("3.00 GB", buf);

    format_bytes(2ULL * 1024 * 1024 * 1024 * 1024, buf, sizeof(buf));
    TEST_ASSERT_EQUAL_STRING("2.00 TB", buf);
}

void test_format_bytes_caps_at_tb(void)
{
    char buf[64];

    /* Beyond TB the value keeps scaling inside the last unit */
    format_bytes(3ULL * 1024 * 1024 * 1024 * 1024, buf, sizeof(buf));
    TEST_ASSERT_EQUAL_STRING("3.00 TB", buf);

    format_bytes(1024ULL * 1024 * 1024 * 1024 * 1024, buf, sizeof(buf));
    TEST_ASSERT_EQUAL_STRING("1024.00 TB", buf);
}

void test_format_bandwidth_units(void)
{
    char buf[64];

    format_bandwidth(0.0, buf, sizeof(buf));
    TEST_ASSERT_EQUAL_STRING("0.00 bps", buf);

    format_bandwidth(999.0, buf, sizeof(buf));
    TEST_ASSERT_EQUAL_STRING("999.00 bps", buf);

    format_bandwidth(1500.0, buf, sizeof(buf));
    TEST_ASSERT_EQUAL_STRING("1.50 Kbps", buf);

    format_bandwidth(2000000.0, buf, sizeof(buf));
    TEST_ASSERT_EQUAL_STRING("2.00 Mbps", buf);

    format_bandwidth(3000000000.0, buf, sizeof(buf));
    TEST_ASSERT_EQUAL_STRING("3.00 Gbps", buf);
}

void test_format_bandwidth_caps_at_gbps(void)
{
    char buf[64];

    format_bandwidth(5000000000.0, buf, sizeof(buf));
    TEST_ASSERT_EQUAL_STRING("5.00 Gbps", buf);
}

void test_format_mac(void)
{
    char buf[32];
    const uint8_t mac[6] = {0x00, 0x11, 0x22, 0xaa, 0xbb, 0xcc};

    format_mac(mac, buf, sizeof(buf));
    TEST_ASSERT_EQUAL_STRING("00:11:22:aa:bb:cc", buf);
}

void test_format_number_with_thousands_separator(void)
{
    char buf[64];

    format_number(0, buf, sizeof(buf));
    TEST_ASSERT_EQUAL_STRING("0", buf);

    format_number(9, buf, sizeof(buf));
    TEST_ASSERT_EQUAL_STRING("9", buf);

    format_number(100, buf, sizeof(buf));
    TEST_ASSERT_EQUAL_STRING("100", buf);

    format_number(1000, buf, sizeof(buf));
    TEST_ASSERT_EQUAL_STRING("1,000", buf);

    format_number(12345, buf, sizeof(buf));
    TEST_ASSERT_EQUAL_STRING("12,345", buf);

    format_number(1234567, buf, sizeof(buf));
    TEST_ASSERT_EQUAL_STRING("1,234,567", buf);

    format_number(123456789, buf, sizeof(buf));
    TEST_ASSERT_EQUAL_STRING("123,456,789", buf);
}

int main(void)
{
    UNITY_BEGIN();

    RUN_TEST(test_format_ip);
    RUN_TEST(test_format_bytes_units);
    RUN_TEST(test_format_bytes_caps_at_tb);
    RUN_TEST(test_format_bandwidth_units);
    RUN_TEST(test_format_bandwidth_caps_at_gbps);
    RUN_TEST(test_format_mac);
    RUN_TEST(test_format_number_with_thousands_separator);

    return UNITY_END();
}
