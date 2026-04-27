// utils.c
#include "cshark.h"

extern pcap_t *pcap_handle;

void print_main_banner() {
    printf("==============================================\n");
    printf("      [C-Shark] The Command-Line Packet Predator      \n");
    printf("==============================================\n\n");
}

void cleanup() {
    printf("\n[C-Shark] Cleaning up resources...\n");
    free_last_session();
    if (pcap_handle) {
        pcap_close(pcap_handle);
    }
}

char* select_device() {
    pcap_if_t *alldevs, *d;
    char errbuf[PCAP_ERRBUF_SIZE];
    int i = 0, choice = 0;
    char input_buf[16];

    if (pcap_findalldevs(&alldevs, errbuf) == -1) {
        fprintf(stderr, "Error finding devices: %s\n", errbuf);
        return NULL;
    }

    printf("[C-Shark] Searching for available interfaces... Found!\n\n");
    for (d = alldevs; d; d = d->next) {
        printf("%d. %s", ++i, d->name);
        if (d->description) printf(" (%s)\n", d->description);
        else printf(" (No description available)\n");
    }

    if (i == 0) {
        printf("\nNo interfaces found! Make sure you run with sudo.\n");
        pcap_freealldevs(alldevs);
        return NULL;
    }

    printf("\nSelect an interface to sniff (1-%d): ", i);
    if (fgets(input_buf, sizeof(input_buf), stdin) == NULL) {
        pcap_freealldevs(alldevs); exit(0);
    }
    if (sscanf(input_buf, "%d", &choice) != 1) {
        choice = -1; // Invalid input
    };

    if (choice < 1 || choice > i) {
        fprintf(stderr, "Invalid selection.\n");
        pcap_freealldevs(alldevs); return NULL;
    }

    d = alldevs;
    for (int j = 0; j < choice - 1; j++) d = d->next;

    char *dev_name = strdup(d->name);
    pcap_freealldevs(alldevs);
    return dev_name;
}

const char* get_known_port_service(int port, int protocol) {
    if (protocol == IPPROTO_TCP) {
        switch(port) {
            case 80: return "HTTP";
            case 443: return "HTTPS";
            case 20: case 21: return "FTP";
            case 22: return "SSH";
            case 23: return "Telnet";
            case 25: return "SMTP";
            case 53: return "DNS";
            case 110: return "POP3";
            case 143: return "IMAP";
            default: return "TCP";
        }
    } else if (protocol == IPPROTO_UDP) {
        switch(port) {
            case 53: return "DNS";
            case 67: case 68: return "DHCP";
            case 69: return "TFTP";
            case 123: return "NTP";
            default: return "UDP";
        }
    } else if (protocol == IPPROTO_ICMP) {
        return "ICMP";
    }
    return "Other";
}

void print_hex_ascii_dump(const u_char *data, int len) {
    int max_len = len;
    if (!data || len <= 0) return;

    for (int i = 0; i < max_len; i++) {
        if (i % 16 == 0) printf("%04x  ", i);
        printf("%02x ", data[i]);
        if (i % 8 == 7) printf(" ");

        if (i % 16 == 15 || i == max_len - 1) {
            if (i % 16 != 15) {
                int gap = 15 - (i % 16);
                for (int j = 0; j < gap; j++) printf("   ");
                if (gap > 7) printf(" ");
            }
            printf(" |");
            const u_char *ch = data + i - (i % 16);
            for (int j = 0; j <= (i % 16); j++) {
                if (isprint(ch[j])) printf("%c", ch[j]);
                else printf(".");
            }
            printf("|\n");
        }
    }
}