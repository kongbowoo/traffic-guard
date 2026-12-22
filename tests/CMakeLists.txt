# Unity test framework (vendored)
add_library(unity STATIC unity/unity.c)
target_include_directories(unity PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/unity)
# Enable double-precision assertion support
target_compile_definitions(unity PUBLIC UNITY_INCLUDE_DOUBLE)

# Include dirs shared by all test targets
set(TEST_INCLUDE_DIRS
    ${CMAKE_SOURCE_DIR}/include
    ${CMAKE_SOURCE_DIR}/include/core
    ${CMAKE_SOURCE_DIR}/include/protocol
    ${CMAKE_SOURCE_DIR}/include/analyzer
    ${CMAKE_SOURCE_DIR}/include/stats
    ${CMAKE_SOURCE_DIR}/include/display
    ${CMAKE_SOURCE_DIR}/include/app
)

# Helper: build a unit test binary and register it with CTest
# Usage: add_unit_test(<name> <source files of module under test>...)
function(add_unit_test name)
    add_executable(${name} ${CMAKE_CURRENT_SOURCE_DIR}/${name}.c ${ARGN})
    target_include_directories(${name} PRIVATE ${TEST_INCLUDE_DIRS})
    target_link_libraries(${name} unity m)
    add_test(NAME ${name} COMMAND ${name})
endfunction()

# Core: generic hash table and buffer utilities
add_unit_test(test_core
    ${CMAKE_SOURCE_DIR}/src/core/hash_table.c
    ${CMAKE_SOURCE_DIR}/src/core/types.c
)

# Protocol: ethernet, IPv4, ICMP, DNS and TLS/JA4 parsing
add_unit_test(test_protocol
    ${CMAKE_SOURCE_DIR}/src/protocol/ethernet.c
    ${CMAKE_SOURCE_DIR}/src/protocol/ip.c
    ${CMAKE_SOURCE_DIR}/src/protocol/icmp.c
    ${CMAKE_SOURCE_DIR}/src/protocol/dns.c
    ${CMAKE_SOURCE_DIR}/src/protocol/tls.c
)

# Analyzer: flow table, IP table, JA4 fingerprint table, geolocation
add_unit_test(test_analyzer
    ${CMAKE_SOURCE_DIR}/src/analyzer/flow_table.c
    ${CMAKE_SOURCE_DIR}/src/analyzer/ip_table.c
    ${CMAKE_SOURCE_DIR}/src/analyzer/fingerprint_table.c
    ${CMAKE_SOURCE_DIR}/src/analyzer/geolocation.c
)

# Stats: counter registry and traffic statistics
add_unit_test(test_stats
    ${CMAKE_SOURCE_DIR}/src/stats/counters.c
    ${CMAKE_SOURCE_DIR}/src/stats/traffic_stats.c
)

# Display: human readable formatting helpers
add_unit_test(test_display
    ${CMAKE_SOURCE_DIR}/src/display/formatter.c
)

# Packet parser boundary and malformed-frame regression tests.
add_unit_test(test_packet_parser
    ${CMAKE_SOURCE_DIR}/src/app/packet_parser.c
    ${CMAKE_SOURCE_DIR}/src/protocol/dns.c
    ${CMAKE_SOURCE_DIR}/src/protocol/tls.c
)
if(USE_DPDK)
    target_link_libraries(test_packet_parser PkgConfig::DPDK)
    target_link_libraries(test_protocol PkgConfig::DPDK)
endif()

# Core: worker-local token bucket rate limiter
add_unit_test(test_token_bucket
    ${CMAKE_SOURCE_DIR}/src/core/token_bucket.c
)

# Core: bounded per-source SYN rate limiter
add_unit_test(test_syn_rate_limiter
    ${CMAKE_SOURCE_DIR}/src/core/syn_rate_limiter.c
    ${CMAKE_SOURCE_DIR}/src/core/token_bucket.c
)

add_unit_test(test_queue_plan)
