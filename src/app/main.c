/* Feature test macros - must be before any includes */
#ifndef USE_DPDK
    #define _DEFAULT_SOURCE
    #define _BSD_SOURCE
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <unistd.h>
#include <time.h>
#include <errno.h>

#ifdef USE_DPDK
    #include <rte_eal.h>
    #include <rte_lcore.h>
    #include <rte_launch.h>
    #include <rte_debug.h>
    #include <rte_cycles.h>

    #include "app/dataplane.h"
    #define DPDK_MODE 1
#else
    #define DPDK_MODE 0
    /* Non-DPDK mode - use libpcap for packet capture */
    #include <pcap.h>
    #ifdef __linux__
        #include "app/lite_dataplane.h"
    #endif
#endif

#include "packet_parser.h"
#include "stats_collector.h"
#include "display/renderer.h"
#include "../analyzer/geolocation.h"

/* Global state */
#ifdef USE_DPDK
_Static_assert(ATOMIC_BOOL_LOCK_FREE == 2, "signal-safe stop requires lock-free bool");
static atomic_bool g_running = true;
#else
static volatile sig_atomic_t g_running = 1;
#endif
static struct stats_collector *g_collector = NULL;
static struct renderer *g_renderer = NULL;

/* Signal handler */
static void signal_handler(int signum)
{
    (void)signum;
    g_running = 0;
}

#ifdef USE_DPDK
static uint16_t positive_u16(const char *s)
{
    if (!*s || strspn(s,"0123456789") != strlen(s)) return 0;
    unsigned long n=strtoul(s,NULL,10);
    return n<=UINT16_MAX ? (uint16_t)n : 0;
}
#else
/* Packet capture using libpcap (non-DPDK mode) */
static int raw_socket_receive(const char *interface, struct stats_collector *collector, int promiscuous)
{
    char errbuf[PCAP_ERRBUF_SIZE];
    pcap_t *handle;
    struct pcap_pkthdr *header;
    const u_char *packet;
    struct packet_info info;
    time_t last_display = time(NULL);
    int ret;

    /* Open the device for packet capture */
    handle = pcap_open_live(interface, 65536, promiscuous, 1000, errbuf);
    if (handle == NULL) {
        fprintf(stderr, "Could not open device %s: %s\n", interface, errbuf);
        return EXIT_FAILURE;
    }

    printf("Listening on interface %s (non-DPDK mode using libpcap)...\n", interface);
    printf("Press Ctrl+C to stop\n\n");

    while (g_running) {
        /* Read a packet with timeout (1000ms) */
        ret = pcap_next_ex(handle, &header, &packet);

        if (ret == 0) {
            /* Timeout - check if we need to update display */
            time_t now = time(NULL);
            if (now - last_display >= 1) {
                stats_collector_snapshot(collector);

                const struct stats_snapshot *snapshot = stats_collector_get_snapshot(collector);
                const struct geo_db *geo_db = stats_collector_get_geo_db(collector);
                if (snapshot && g_renderer) {
                    renderer_render_all(g_renderer,
                                        &snapshot->stats,
                                        snapshot->bandwidth,
                                        (struct flow_entry **)snapshot->top_flows,
                                        (struct ip_entry **)snapshot->top_src_ips,
                                        (struct ip_entry **)snapshot->top_dst_ips,
                                        (struct fingerprint_entry **)snapshot->top_fingerprints,
                                        geo_db);
                }

                last_display = now;
            }
            continue;
        }

        if (ret < 0) {
            fprintf(stderr, "Error reading packet: %s\n", pcap_geterr(handle));
            pcap_close(handle);
            return g_running ? EXIT_FAILURE : EXIT_SUCCESS;
        }

        /* Parse the packet */
        if (packet_parse_buffer(packet, header->caplen, &info) == 0 && info.valid) {
            stats_collector_process(collector, &info, info.total_len);
        }

        /* Update display every second */
        time_t now = time(NULL);
        if (now - last_display >= 1) {
            stats_collector_snapshot(collector);

            const struct stats_snapshot *snapshot = stats_collector_get_snapshot(collector);
            const struct geo_db *geo_db = stats_collector_get_geo_db(collector);
            if (snapshot && g_renderer) {
                renderer_render_all(g_renderer,
                                    &snapshot->stats,
                                    snapshot->bandwidth,
                                    (struct flow_entry **)snapshot->top_flows,
                                    (struct ip_entry **)snapshot->top_src_ips,
                                    (struct ip_entry **)snapshot->top_dst_ips,
                                    (struct fingerprint_entry **)snapshot->top_fingerprints,
                                    geo_db);
            }

            last_display = now;
        }
    }

    /* Close the capture handle */
    pcap_close(handle);
    return 0;
}
#endif

/* Print usage */
static void print_usage(const char *prog_name)
{
    printf("Usage: %s [options]\n", prog_name);
    printf("\n");
#ifdef USE_DPDK
    printf("DPDK Mode:\n");
    printf("  [EAL options] -- [APP options]\n");
    printf("\nEAL options:\n");
    printf("  -c COREMASK      Hexadecimal bitmask of cores to run on\n");
    printf("  -n NUM           Number of memory channels\n");
    printf("  --file-prefix    Prefix for hugepage files\n");
    printf("\nAPP options:\n");
    printf("  --port NAME      DPDK port name (default: 0000:00:01.0)\n");
    printf("  --mode mirror|inline  Default mirror; inline requires --port and --peer\n");
    printf("  --peer NAME      Second port for bidirectional forwarding\n");
    printf("  --allow-remote   Allow remote workers or an unknown NIC NUMA node\n");
    printf("  --fixed-queues   Pre-steered RX queues without RSS (lab only)\n");
    printf("  --queues N       Number of RX/TX queues (default: 1)\n");
    printf("  --defense-policy PATH   Protected-object limit file (optional)\n");
    printf("  --defense-mode monitor|enforce   Default monitor; enforce requires inline\n");
    printf("  --ring-size N    RX/TX ring size (default: 512)\n");
#else
    printf("Non-DPDK Mode (raw socket):\n");
    printf("  -i INTERFACE     Network interface to capture from\n");
    printf("  --headless       Disable interactive terminal display\n");
    printf("  --no-promisc     Capture without requesting promiscuous mode\n");
#ifdef __linux__
    printf("  --af-packet      Select experimental Linux AF_PACKET backend (explicit -i required)\n");
    printf("  --mode mirror|inline    Default mirror; inline requires two isolated Ethernet ports\n");
    printf("  --peer INTERFACE Second interface for bidirectional inline forwarding\n");
    printf("  --defense-policy PATH   Shared protected-object policy file\n");
    printf("  --defense-mode monitor|enforce   Default monitor; enforce requires inline + policy\n");
#endif
#endif
    printf("  --help          Show this help message\n");
    printf("\nExamples:\n");
#ifdef USE_DPDK
    printf("  %s -c 0x3 -n 4 -- --port 0000:00:01.0\n", prog_name);
#else
    printf("  %s -i eth0\n", prog_name);
#endif
}

int main(int argc, char *argv[])
{
    int ret = 0;
    int headless = 0;

#ifdef USE_DPDK
    struct tg_options options = {.queues=1,.ring=512};
    int split=1;
    while (split<argc && strcmp(argv[split],"--")) split++;
    for (int i=split+1;i<argc;i++) {
        const char *key=argv[i];
        if (!strcmp(key,"--allow-remote")) options.allow_remote=true;
        else if (!strcmp(key,"--fixed-queues")) options.fixed_queues=true;
        else if (!strcmp(key,"--help") || !strcmp(key,"-h")) {
            print_usage(argv[0]);
            return 0;
        } else {
            if (++i==argc) return EXIT_FAILURE;
            const char *value=argv[i];
            if (!strcmp(key,"--port")) options.port=value;
            else if (!strcmp(key,"--peer")) options.peer=value;
            else if (!strcmp(key,"--defense-policy")) options.defense_policy=value;
            else if (!strcmp(key,"--defense-mode") && !strcmp(value,"monitor")) options.defense_enforce=false;
            else if (!strcmp(key,"--defense-mode") && !strcmp(value,"enforce")) options.defense_enforce=true;
            else if (!strcmp(key,"--queues")) options.queues=positive_u16(value);
            else if (!strcmp(key,"--ring-size")) options.ring=positive_u16(value);
            else if (!strcmp(key,"--mode") && !strcmp(value,"inline")) options.inline_mode=true;
            else if (!strcmp(key,"--mode") && !strcmp(value,"mirror")) options.inline_mode=false;
            else { print_usage(argv[0]); return EXIT_FAILURE; }
        }
    }
    if (options.defense_enforce && (!options.inline_mode || !options.defense_policy)) {
        fprintf(stderr,"Defense enforcement requires inline mode and an explicit policy\n");
        return EXIT_FAILURE;
    }
    if (!options.queues || !options.ring ||
        (options.inline_mode ? (!options.port || !options.peer) : options.peer!=NULL)) {
        print_usage(argv[0]);
        return EXIT_FAILURE;
    }
    if (!options.port) options.port="0000:00:01.0";
    if (rte_eal_init(argc,argv)<0) return EXIT_FAILURE;
#else
    /* Parse non-DPDK arguments */
    const char *interface = "eth0";
    int promiscuous = 1;
#ifdef __linux__
    struct tg_lite_options lite={0};
    bool af_packet=false, interface_set=false, lite_args=false;
#endif

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "-i") == 0 && i + 1 < argc) {
            interface = argv[++i];
#ifdef __linux__
            interface_set=true;
        } else if (!strcmp(argv[i],"--af-packet")) {
            af_packet=true;
        } else if (!strcmp(argv[i],"--mode") && i+1<argc) {
            lite_args=true;
            const char *mode=argv[++i];
            if (!strcmp(mode,"inline")) lite.inline_mode=true;
            else if (!strcmp(mode,"mirror")) lite.inline_mode=false;
            else return EXIT_FAILURE;
        } else if (!strcmp(argv[i],"--peer") && i+1<argc) {
            lite_args=true; lite.peer=argv[++i];
        } else if (!strcmp(argv[i],"--defense-policy") && i+1<argc) {
            lite_args=true; lite.defense_policy=argv[++i];
        } else if (!strcmp(argv[i],"--defense-mode") && i+1<argc) {
            lite_args=true;
            const char *mode=argv[++i];
            if (!strcmp(mode,"enforce")) lite.enforce=true;
            else if (!strcmp(mode,"monitor")) lite.enforce=false;
            else return EXIT_FAILURE;
#endif
        } else if (strcmp(argv[i], "--headless") == 0) {
            headless = 1;
        } else if (strcmp(argv[i], "--no-promisc") == 0) {
            promiscuous = 0;
        } else if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            print_usage(argv[0]);
            return 0;
        } else { print_usage(argv[0]); return EXIT_FAILURE; }
    }

#ifdef __linux__
    lite.interface=interface;
    lite.promiscuous=promiscuous;
    if ((!af_packet && lite_args) || (af_packet && (!interface_set ||
        (lite.inline_mode ? (!lite.peer || !promiscuous || !strcmp(interface,lite.peer)) : lite.peer!=NULL) ||
        (lite.enforce && (!lite.inline_mode || !lite.defense_policy))))) {
        fprintf(stderr,"AF_PACKET requires explicit interface; inline requires distinct Ethernet ports and promiscuous membership; enforcement requires inline and policy\n");
        return EXIT_FAILURE;
    }
#endif
    printf("Starting TrafficGuard on interface %s (non-DPDK mode)...\n", interface);
#endif

    /* Setup signal handlers */
    signal(SIGINT, signal_handler);
    signal(SIGTERM, signal_handler);

    /* Initialize statistics collector */
    struct stats_config stats_cfg = {
        .flow_table_size = 1024,
        .ip_table_size = 1024,
        .fingerprint_table_size = 1024,
        .enable_geo = true
    };

    g_collector = stats_collector_init(&stats_cfg);
    if (!g_collector) {
        fprintf(stderr, "Failed to initialize statistics collector\n");
        return EXIT_FAILURE;
    }

    /* Initialize renderer unless running as a headless service. */
    if (!headless) {
        g_renderer = renderer_console_create();
        if (!g_renderer) {
            fprintf(stderr, "Failed to initialize renderer\n");
            stats_collector_destroy(g_collector);
            return EXIT_FAILURE;
        }
        if (g_renderer->init) {
            g_renderer->init(g_renderer);
        }
    }

#ifdef USE_DPDK
    ret=tg_run(&options,&g_running,g_collector,g_renderer);
    rte_eal_cleanup();
#else
    /* Run raw socket receiver */
#ifdef __linux__
    if (af_packet) ret=tg_lite_run(&lite,&g_running,g_collector,g_renderer);
    else
#endif
    ret = raw_socket_receive(interface, g_collector, promiscuous);
#endif

    /* Cleanup */
    printf("\nShutting down...\n");

    if (g_renderer) {
        if (g_renderer->cleanup) g_renderer->cleanup(g_renderer);
        renderer_destroy(g_renderer);
    }

    stats_collector_destroy(g_collector);

    return ret;
}
