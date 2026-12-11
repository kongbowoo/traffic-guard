#include "unity.h"
#include "app/packet_parser.h"
#include "core/config.h"
#include <string.h>

static uint8_t packet[14 + 20 + 20];

void setUp(void) {}
void tearDown(void) {}

static void build_tcp_packet(void)
{
    memset(packet, 0, sizeof(packet));
    packet[12] = 0x08;
    packet[13] = 0x00;

    packet[14] = 0x45;       /* IPv4, 20-byte header */
    packet[16] = 0x00;
    packet[17] = 0x28;       /* IPv4 total length: 40 */
    packet[22] = 64;
    packet[23] = 6;          /* TCP */
    packet[26] = 192;
    packet[27] = 0;
    packet[28] = 2;
    packet[29] = 1;
    packet[30] = 198;
    packet[31] = 51;
    packet[32] = 100;
    packet[33] = 2;

    packet[34] = 0xC0;
    packet[35] = 0x00;       /* source port 49152 */
    packet[36] = 0x01;
    packet[37] = 0xBB;       /* destination port 443 */
    packet[46] = 0x50;       /* TCP data offset: 20 bytes */
}

void test_parser_accepts_valid_tcp_packet(void)
{
    struct packet_info info;
    build_tcp_packet();

    TEST_ASSERT_EQUAL_INT(0, packet_parse_buffer(packet, sizeof(packet), &info));
    TEST_ASSERT_TRUE(info.valid);
    TEST_ASSERT_EQUAL_UINT8(4, info.ip_version);
    TEST_ASSERT_EQUAL_UINT8(6, info.ip_protocol);
    TEST_ASSERT_EQUAL_UINT16(443, info.key.dst_port);
    TEST_ASSERT_EQUAL_UINT8(APP_PROTO_HTTPS, info.app_protocol);
}

void test_parser_rejects_invalid_ipv4_header_length(void)
{
    struct packet_info info;
    build_tcp_packet();
    packet[14] = 0x44;       /* IHL below the IPv4 minimum */

    TEST_ASSERT_EQUAL_INT(-1, packet_parse_buffer(packet, sizeof(packet), &info));
    TEST_ASSERT_FALSE(info.valid);
}

void test_parser_rejects_ipv4_total_length_beyond_capture(void)
{
    struct packet_info info;
    build_tcp_packet();
    packet[16] = 0x10;
    packet[17] = 0x00;

    TEST_ASSERT_EQUAL_INT(-1, packet_parse_buffer(packet, sizeof(packet), &info));
    TEST_ASSERT_FALSE(info.valid);
}

void test_parser_rejects_invalid_tcp_data_offset(void)
{
    struct packet_info info;
    build_tcp_packet();
    packet[46] = 0x40;       /* TCP header length below 20 bytes */

    TEST_ASSERT_EQUAL_INT(-1, packet_parse_buffer(packet, sizeof(packet), &info));
    TEST_ASSERT_FALSE(info.valid);
}

void test_parser_identifies_initial_syn(void)
{
    struct packet_info info;
    build_tcp_packet();
    packet[47] = 0x02; /* SYN, no ACK */

    TEST_ASSERT_EQUAL_INT(0, packet_parse_buffer(packet, sizeof(packet), &info));
    TEST_ASSERT_TRUE(info.valid);
    TEST_ASSERT_TRUE(info.tcp_syn);
    TEST_ASSERT_FALSE(info.tcp_ack);
    TEST_ASSERT_TRUE(info.tcp_initial_syn);
}

void test_parser_does_not_classify_syn_ack_as_initial_syn(void)
{
    struct packet_info info;
    build_tcp_packet();
    packet[47] = 0x12; /* SYN + ACK */

    TEST_ASSERT_EQUAL_INT(0, packet_parse_buffer(packet, sizeof(packet), &info));
    TEST_ASSERT_TRUE(info.tcp_syn);
    TEST_ASSERT_TRUE(info.tcp_ack);
    TEST_ASSERT_FALSE(info.tcp_initial_syn);
}

void test_parser_rejects_null_arguments(void)
{
    struct packet_info info;
    TEST_ASSERT_EQUAL_INT(-1, packet_parse_buffer(NULL, sizeof(packet), &info));
    TEST_ASSERT_EQUAL_INT(-1, packet_parse_buffer(packet, sizeof(packet), NULL));
}

int main(void)
{
    UNITY_BEGIN();
    RUN_TEST(test_parser_accepts_valid_tcp_packet);
    RUN_TEST(test_parser_rejects_invalid_ipv4_header_length);
    RUN_TEST(test_parser_rejects_ipv4_total_length_beyond_capture);
    RUN_TEST(test_parser_rejects_invalid_tcp_data_offset);\n    RUN_TEST(test_parser_identifies_initial_syn);\n    RUN_TEST(test_parser_does_not_classify_syn_ack_as_initial_syn);
    RUN_TEST(test_parser_rejects_null_arguments);
    return UNITY_END();
}
