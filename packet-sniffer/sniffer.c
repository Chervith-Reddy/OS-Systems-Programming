// sniffer.c
#include "cshark.h"

pcap_t *pcap_handle = NULL;

void packet_handler(u_char *args, const struct pcap_pkthdr *header, const u_char *packet) {
    (void)args;

    struct captured_packet* p = store_packet(header, packet);
    if (p) {
        print_packet_analysis(p, 0);
    } else {
        static int warned = 0;
        if (!warned) {
            printf("\n[WARNING] Packet buffer full - dropping subsequent packets!\n");
            warned = 1;
        }
    }
}

void start_sniffing(char *dev, const char *filter_str) {
    char errbuf[PCAP_ERRBUF_SIZE];
    struct bpf_program fp;
    bpf_u_int32 net = 0;

    free_last_session();
    printf("\n[C-Shark] Previous session cleared. Starting new capture...\n");

    pcap_handle = pcap_open_live(dev, BUFSIZ, 1, 1000, errbuf);
    if (pcap_handle == NULL) {
        fprintf(stderr, "Couldn't open device %s: %s\n", dev, errbuf);
        return;
    }

    if (filter_str) {
        if (pcap_compile(pcap_handle, &fp, filter_str, 0, net) == -1) {
            fprintf(stderr, "Couldn't parse filter %s: %s\n", filter_str, pcap_geterr(pcap_handle));
            pcap_close(pcap_handle); pcap_handle = NULL; return;
        }
        if (pcap_setfilter(pcap_handle, &fp) == -1) {
            fprintf(stderr, "Couldn't install filter %s: %s\n", filter_str, pcap_geterr(pcap_handle));
            pcap_freecode(&fp);
            pcap_close(pcap_handle); pcap_handle = NULL; return;
        }
        printf("[C-Shark] Filter '%s' applied.\n", filter_str);
        pcap_freecode(&fp);
    }
    
    printf("[C-Shark] Starting live capture on '%s'. Press Ctrl+C to stop.\n", dev);
    pcap_loop(pcap_handle, -1, packet_handler, NULL);
    pcap_close(pcap_handle);
    pcap_handle = NULL;
    printf("\n[C-Shark] Capture stopped. %u packets captured this session.\n", get_session_packet_count());
}

void sigint_handler(int signum) {
    (void)signum;
    if (pcap_handle) {
        pcap_breakloop(pcap_handle);
    } else {
        printf("\n[C-Shark] Ctrl+C detected. Exiting.\n");
        exit(0);
    }
}