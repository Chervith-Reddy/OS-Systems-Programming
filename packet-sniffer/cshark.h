// cshark.h
#ifndef CSHARK_H
#define CSHARK_H

#include <sys/types.h>
#include <pcap.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <ctype.h>
#include <time.h>
#include <arpa/inet.h>
#include <net/ethernet.h>
#include <netinet/ip.h>
#include <netinet/ip6.h>
#include <netinet/tcp.h>
#include <netinet/udp.h>
#include <netinet/if_ether.h>

// --- Configuration ---
#define MAX_PACKETS 10000
#define MAX_PAYLOAD_DUMP 64

// --- Main Data Structure ---
struct captured_packet {
    struct pcap_pkthdr header;
    u_char *data;
    unsigned int id;
};

// --- Function Prototypes ---

// from utils.c
void print_main_banner();
char* select_device();
void cleanup();
const char* get_known_port_service(int port, int protocol);
void print_hex_ascii_dump(const u_char *data, int len);

// from sniffer.c
void start_sniffing(char *dev, const char *filter_str);
void sigint_handler(int signum);

// from session.c
void inspect_session();
void free_last_session();
unsigned int get_session_packet_count();
struct captured_packet* store_packet(const struct pcap_pkthdr *header, const u_char *data);

// from dissector.c
void print_packet_analysis(const struct captured_packet *p, int is_detailed);

#endif // CSHARK_H