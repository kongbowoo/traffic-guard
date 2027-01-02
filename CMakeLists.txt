cmake_minimum_required(VERSION 3.16)
project(traffic_guard VERSION 0.2.0 LANGUAGES C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS ON)

include(CTest)

# Native production remains C11. C++17 and GoogleTest are test-only.
# Enable explicitly for development and require it in native CI.
option(TG_ENABLE_GTEST "Build GoogleTest unit tests (development/CI)" OFF)
if(TG_ENABLE_GTEST AND NOT BUILD_TESTING)
    message(FATAL_ERROR "TG_ENABLE_GTEST requires BUILD_TESTING=ON")
endif()
find_package(PkgConfig QUIET)

# Preserve automatic DPDK detection while allowing an explicit fallback build.
option(USE_DPDK "Build with DPDK poll-mode drivers when available" ON)
if(USE_DPDK)
    if(PKG_CONFIG_FOUND)
        pkg_check_modules(DPDK QUIET IMPORTED_TARGET libdpdk)
    endif()
    if(NOT DPDK_FOUND)
        message(WARNING "DPDK was requested but libdpdk was not found; building libpcap mode.")
        set(USE_DPDK OFF)
    endif()
endif()

if(USE_DPDK)
    # Protocol headers use the same DPDK-backed types across all libraries.
    add_compile_definitions(USE_DPDK=1)
    include_directories(${DPDK_INCLUDE_DIRS})
    add_compile_options(${DPDK_CFLAGS_OTHER})
endif()

if(NOT USE_DPDK)
    if(PKG_CONFIG_FOUND)
        pkg_check_modules(PCAP QUIET IMPORTED_TARGET libpcap)
    endif()
    if(NOT PCAP_FOUND)
        find_path(PCAP_INCLUDE_DIR NAMES pcap/pcap.h pcap.h)
        find_library(PCAP_LIBRARY NAMES pcap)
        if(NOT PCAP_INCLUDE_DIR OR NOT PCAP_LIBRARY)
            message(FATAL_ERROR "libpcap development files are required when USE_DPDK=OFF")
        endif()
    endif()
endif()

set(PROJECT_INCLUDE_DIRS
    ${CMAKE_CURRENT_SOURCE_DIR}/include
    ${CMAKE_CURRENT_SOURCE_DIR}/include/core
    ${CMAKE_CURRENT_SOURCE_DIR}/include/protocol
    ${CMAKE_CURRENT_SOURCE_DIR}/include/analyzer
    ${CMAKE_CURRENT_SOURCE_DIR}/include/stats
    ${CMAKE_CURRENT_SOURCE_DIR}/include/display
    ${CMAKE_CURRENT_SOURCE_DIR}/include/app
)

function(configure_project_target target)
    target_include_directories(${target} PUBLIC ${PROJECT_INCLUDE_DIRS})
    target_compile_options(${target} PRIVATE
        $<$<C_COMPILER_ID:GNU,Clang>:-Wall;-Wextra;-Wpedantic>
    )
endfunction()

# Layered libraries: every source file is compiled exactly once.
add_library(core_lib STATIC
    src/core/hash_table.c
    src/core/types.c
    src/core/token_bucket.c
    src/core/syn_rate_limiter.c
)
configure_project_target(core_lib)

add_library(protocol_lib STATIC
    src/protocol/ethernet.c
    src/protocol/ip.c
    src/protocol/icmp.c
    src/protocol/dns.c
    src/protocol/tls.c
)
configure_project_target(protocol_lib)
target_link_libraries(protocol_lib PUBLIC core_lib)

add_library(analyzer_lib STATIC
    src/analyzer/flow_table.c
    src/analyzer/ip_table.c
    src/analyzer/fingerprint_table.c
    src/analyzer/geolocation.c
)
configure_project_target(analyzer_lib)
target_link_libraries(analyzer_lib PUBLIC core_lib)

add_library(security_lib STATIC src/security/detection.c src/security/rate_detector.c src/security/policy.c src/security/dns_window.c src/security/event.c src/security/tls_features.c src/security/defense.c src/security/policy_pipeline.c src/security/udp_session.c src/security/tcp_session.c src/security/tcp_wire.c src/security/blocklist.c src/security/attack_evidence.c src/security/rule_telemetry.c)
configure_project_target(security_lib)
target_link_libraries(security_lib PUBLIC core_lib)

add_library(stats_lib STATIC
    src/stats/counters.c
    src/stats/traffic_stats.c
)
configure_project_target(stats_lib)
target_link_libraries(stats_lib PUBLIC core_lib)

add_library(display_lib STATIC
    src/display/formatter.c
    src/display/renderer.c
)
configure_project_target(display_lib)
target_link_libraries(display_lib PUBLIC stats_lib analyzer_lib)

set(APP_SOURCES
    src/app/frame_pipeline.c
    src/app/lite_policy.c
    src/app/packet_parser.c
    src/app/stats_collector.c
)
if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    list(APPEND APP_SOURCES src/app/packet_socket.c src/app/lite_dataplane.c)
endif()
if(USE_DPDK)
    list(APPEND APP_SOURCES src/dpdk_adapter.c src/app/dataplane.c)
endif()

add_library(app_lib STATIC ${APP_SOURCES})
configure_project_target(app_lib)
target_link_libraries(app_lib PUBLIC
    protocol_lib
    analyzer_lib
    stats_lib
    display_lib
    security_lib
    core_lib
    m
)
if(USE_DPDK)
    target_link_libraries(app_lib PUBLIC PkgConfig::DPDK)
else()
    if(PCAP_FOUND)
        target_link_libraries(app_lib PUBLIC PkgConfig::PCAP)
    else()
        target_include_directories(app_lib PUBLIC ${PCAP_INCLUDE_DIR})
        target_link_libraries(app_lib PUBLIC ${PCAP_LIBRARY})
    endif()
endif()

add_executable(traffic_analyzer src/app/main.c)
configure_project_target(traffic_analyzer)
target_link_libraries(traffic_analyzer PRIVATE app_lib)

# Keep the existing target and command for downstream scripts.
add_custom_command(TARGET traffic_analyzer POST_BUILD
    COMMAND ${CMAKE_COMMAND} -E copy_if_different
        "$<TARGET_FILE:traffic_analyzer>" "$<TARGET_FILE_DIR:traffic_analyzer>/traffic-guard"
    VERBATIM)
install(TARGETS traffic_analyzer RUNTIME DESTINATION bin)
install(PROGRAMS "$<TARGET_FILE:traffic_analyzer>" DESTINATION bin RENAME traffic-guard)

if(BUILD_TESTING)
    add_subdirectory(tests)

    if(TG_ENABLE_GTEST)
        enable_language(CXX)
        find_package(GTest CONFIG REQUIRED)
        include(GoogleTest)
        add_executable(tg_gtest
            tests/gtest/test_token_bucket.cpp
            tests/gtest/test_frame_pipeline.cpp
            tests/gtest/test_p5_protocols.cpp)
        configure_project_target(tg_gtest)
        target_compile_features(tg_gtest PRIVATE cxx_std_17)
        set_target_properties(tg_gtest PROPERTIES CXX_EXTENSIONS OFF)
        target_link_libraries(tg_gtest PRIVATE app_lib core_lib GTest::gtest_main)
        gtest_discover_tests(tg_gtest TEST_PREFIX "gtest."
            PROPERTIES LABELS "gtest")
    endif()
    add_executable(test_frame_pipeline tests/test_frame_pipeline.c)
    configure_project_target(test_frame_pipeline)
    target_link_libraries(test_frame_pipeline PRIVATE app_lib)
    add_test(NAME frame_pipeline COMMAND test_frame_pipeline)
    add_executable(test_lite_policy tests/test_lite_policy.c)
    configure_project_target(test_lite_policy)
    target_link_libraries(test_lite_policy PRIVATE app_lib)
    add_test(NAME lite_policy_pipeline COMMAND test_lite_policy)
    find_package(Threads REQUIRED)
    add_executable(test_tcp_session tests/test_tcp_session.c)
    configure_project_target(test_tcp_session)
    target_link_libraries(test_tcp_session PRIVATE security_lib Threads::Threads)
    add_test(NAME security_tcp_session COMMAND test_tcp_session)
    add_executable(test_defense tests/test_defense.c)
    configure_project_target(test_defense)
    target_link_libraries(test_defense PRIVATE security_lib)
    add_test(NAME security_defense COMMAND test_defense)
    add_executable(test_blocklist tests/test_blocklist.c)
    configure_project_target(test_blocklist)
    target_link_libraries(test_blocklist PRIVATE security_lib)
    add_test(NAME security_blocklist COMMAND test_blocklist)
    add_executable(test_attack_evidence tests/test_attack_evidence.c)
    configure_project_target(test_attack_evidence)
    target_link_libraries(test_attack_evidence PRIVATE security_lib)
    add_test(NAME security_attack_evidence COMMAND test_attack_evidence)
    add_executable(test_detection_engine tests/test_detection_engine.c)
    configure_project_target(test_detection_engine)
    target_link_libraries(test_detection_engine PRIVATE security_lib)
    add_test(NAME security_detection_engine COMMAND test_detection_engine)
    add_executable(test_security_modules tests/test_security_modules.c)
    configure_project_target(test_security_modules)
    target_link_libraries(test_security_modules PRIVATE security_lib m)
    add_test(NAME security_modules COMMAND test_security_modules)
    add_executable(test_dns_window tests/test_dns_window.c)
    configure_project_target(test_dns_window)
    target_link_libraries(test_dns_window PRIVATE security_lib m)
    add_test(NAME security_dns_window COMMAND test_dns_window)
    add_executable(test_security_event tests/test_security_event.c)
    configure_project_target(test_security_event)
    target_link_libraries(test_security_event PRIVATE security_lib)
    add_test(NAME security_event COMMAND test_security_event)
    add_executable(test_tls_features tests/test_tls_features.c)
    configure_project_target(test_tls_features)
    target_link_libraries(test_tls_features PRIVATE security_lib)
    add_test(NAME security_tls_features COMMAND test_tls_features)
endif()

message(STATUS "TrafficGuard ${PROJECT_VERSION}")
message(STATUS "  DPDK enabled: ${USE_DPDK}")
message(STATUS "  Build type:  ${CMAKE_BUILD_TYPE}")
message(STATUS "  C compiler:  ${CMAKE_C_COMPILER}")

add_custom_target(info
    COMMAND ${CMAKE_COMMAND} -E echo "TrafficGuard ${PROJECT_VERSION}"
    COMMAND ${CMAKE_COMMAND} -E echo "DPDK enabled: ${USE_DPDK}"
    COMMAND ${CMAKE_COMMAND} -E echo "Build type: ${CMAKE_BUILD_TYPE}"
)

add_library(tg_policy SHARED src/security/detection.c src/security/threshold.c src/security/defense.c src/core/token_bucket.c)
configure_project_target(tg_policy)
install(TARGETS tg_policy LIBRARY DESTINATION lib)
if(BUILD_TESTING)
    add_executable(bench_parser bench/parser.c)
    configure_project_target(bench_parser)
    target_link_libraries(bench_parser PRIVATE app_lib)
    add_executable(bench_window bench/window.c)
    configure_project_target(bench_window)
    target_link_libraries(bench_window PRIVATE tg_policy)
    add_test(NAME policy_window_check COMMAND bench_window)
endif()
