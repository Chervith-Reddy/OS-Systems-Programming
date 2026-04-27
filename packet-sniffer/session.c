// session.c
#include "cshark.h"

static struct captured_packet *packet_buffer[MAX_PACKETS];
static unsigned int packet_count = 0;
static unsigned int session_packet_id = 0;

unsigned int get_session_packet_count() {
    return session_packet_id;
}

struct captured_packet* store_packet(const struct pcap_pkthdr *header, const u_char *data) {
    if (packet_count >= MAX_PACKETS) return NULL;

    struct captured_packet *p = malloc(sizeof(struct captured_packet));
    if (!p) { return NULL; }

    p->data = malloc(header->caplen);
    if (!p->data) { free(p); return NULL; }

    memcpy(&p->header, header, sizeof(struct pcap_pkthdr));
    memcpy(p->data, data, header->caplen);
    p->id = ++session_packet_id;

    packet_buffer[packet_count++] = p;
    return p;
}

void inspect_session() {
    if (packet_count == 0) {
        printf("\n[C-Shark] No packets in the last session to inspect.\n");
        return;
    }
    printf("\n--- Inspecting Last Session (%u packets) ---\n", packet_count);
    
    for (unsigned int i = 0; i < packet_count; ++i) {
        struct captured_packet *p = packet_buffer[i];
        char time_buf[64];
        strftime(time_buf, sizeof(time_buf), "%Y-%m-%d %H:%M:%S", localtime(&p->header.ts.tv_sec));
        printf("  ID: %-5u | Time: %s.%06ld | Len: %-5u bytes\n", p->id, time_buf, (long)p->header.ts.tv_usec, p->header.len);
    }

    int choice_id = 0;
    char input_buf[16];
    printf("\nEnter Packet ID to inspect (or 0 to return to menu): ");
    if (fgets(input_buf, sizeof(input_buf), stdin) == NULL) return;
    if (sscanf(input_buf, "%d", &choice_id) != 1) {
        choice_id = -1; // Invalid input
    };

    if (choice_id <= 0) return;

    for (unsigned int i = 0; i < packet_count; ++i) {
        if (packet_buffer[i]->id == (unsigned int)choice_id) {
            print_packet_analysis(packet_buffer[i], 1);
            return;
        }
    }
    printf("\nPacket with ID %d not found in this session.\n", choice_id);
}

void free_last_session() {
    for (unsigned int i = 0; i < packet_count; ++i) {
        free(packet_buffer[i]->data);
        free(packet_buffer[i]);
    }
    packet_count = 0;
    session_packet_id = 0;
}