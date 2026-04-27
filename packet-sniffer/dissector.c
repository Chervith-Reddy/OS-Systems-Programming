// dissector.c
#include "cshark.h"

void print_packet_analysis(const struct captured_packet *p, int is_detailed) {
    const struct pcap_pkthdr *header = &p->header;
    const u_char *packet = p->data;
    char time_buf[64];
    strftime(time_buf, sizeof(time_buf), "%Y-%m-%d %H:%M:%S", localtime(&header->ts.tv_sec));

    const char* separator = "=================================================================";

    if (!is_detailed) {
        printf("%s\n", separator);
    }
    printf("Packet #%u | Timestamp: %s.%06ld | Captured Length: %u bytes | Original Length: %u bytes\n",
           p->id, time_buf, (long)header->ts.tv_usec, header->caplen, header->len);

    if (header->caplen < header->len) {
        printf("[TRUNCATED: captured %u of %u bytes]\n", header->caplen, header->len);
    }

    if (header->caplen == 0) {
        printf("Zero-length packet.\n");
        return;
    }

    // --- L2: Ethernet Header ---
    if (header->caplen < sizeof(struct ether_header)) {
        printf("L2 (Ethernet): Packet too small for Ethernet header.\n");
        return;
    }
    const struct ether_header *eth_header = (struct ether_header *)packet;
    int eth_offset = sizeof(struct ether_header);
    uint16_t ether_type = ntohs(eth_header->ether_type);

    printf("L2 (Ethernet): Dst MAC: %02x:%02x:%02x:%02x:%02x:%02x | Src MAC: %02x:%02x:%02x:%02x:%02x:%02x | ",
           eth_header->ether_dhost[0], eth_header->ether_dhost[1], eth_header->ether_dhost[2], eth_header->ether_dhost[3], eth_header->ether_dhost[4], eth_header->ether_dhost[5],
           eth_header->ether_shost[0], eth_header->ether_shost[1], eth_header->ether_shost[2], eth_header->ether_shost[3], eth_header->ether_shost[4], eth_header->ether_shost[5]);

    if (ether_type == ETHERTYPE_VLAN) {
        if (header->caplen < (unsigned int)eth_offset + 4) { printf("Packet too small for VLAN tag.\n"); return; }
        ether_type = ntohs(*(uint16_t*)(packet + eth_offset + 2));
        eth_offset += 4;
        printf("VLAN -> ");
    }

    const char *eth_type_str = "Unknown";
    if (ether_type == ETHERTYPE_IP) eth_type_str = "IPv4";
    else if (ether_type == ETHERTYPE_IPV6) eth_type_str = "IPv6";
    else if (ether_type == ETHERTYPE_ARP) eth_type_str = "ARP";
    printf("EtherType: %s (0x%04x)\n", eth_type_str, ether_type);

    const u_char *l3_packet = packet + eth_offset;
    unsigned int l3_header_len = 0;
    int transport_protocol = 0;
    int src_port = 0, dst_port = 0;

    // --- L3: Network Layer ---
    if (ether_type == ETHERTYPE_IP) {
        if (header->caplen < eth_offset + sizeof(struct ip)) { goto L7_ANALYSIS; }
        const struct ip *ip_header = (struct ip *)(l3_packet);
        l3_header_len = ip_header->ip_hl * 4;
        if (l3_header_len < 20) { goto L7_ANALYSIS; }
        if (header->caplen < eth_offset + l3_header_len) { goto L7_ANALYSIS; }
        transport_protocol = ip_header->ip_p;

        char src_ip[INET_ADDRSTRLEN], dst_ip[INET_ADDRSTRLEN];
        inet_ntop(AF_INET, &(ip_header->ip_src), src_ip, INET_ADDRSTRLEN);
        inet_ntop(AF_INET, &(ip_header->ip_dst), dst_ip, INET_ADDRSTRLEN);
        const char *proto_str = get_known_port_service(0, transport_protocol);
        printf("L3 (IPv4): Src IP: %s | Dst IP: %s | Protocol: %s (%d) | TTL: %d\n", src_ip, dst_ip, proto_str, transport_protocol, ip_header->ip_ttl);
        if (is_detailed) {
            uint16_t flags_offset = ntohs(ip_header->ip_off);
            printf("    ID: 0x%04x | Total Length: %d | Header Length: %u bytes | Flags: [%s%s]\n", ntohs(ip_header->ip_id), ntohs(ip_header->ip_len), l3_header_len, (flags_offset & IP_DF) ? "DF " : "", (flags_offset & IP_MF) ? "MF" : "");
        }
    } else if (ether_type == ETHERTYPE_IPV6) {
        if (header->caplen < eth_offset + sizeof(struct ip6_hdr)) { goto L7_ANALYSIS; }
        const struct ip6_hdr *ip6_header = (struct ip6_hdr *)(l3_packet);
        l3_header_len = sizeof(struct ip6_hdr);
        transport_protocol = ip6_header->ip6_ctlun.ip6_un1.ip6_un1_nxt;
        
        char src_ip[INET6_ADDRSTRLEN], dst_ip[INET6_ADDRSTRLEN];
        inet_ntop(AF_INET6, &(ip6_header->ip6_src), src_ip, INET6_ADDRSTRLEN);
        inet_ntop(AF_INET6, &(ip6_header->ip6_dst), dst_ip, INET6_ADDRSTRLEN);
        printf("L3 (IPv6): Src IP: %s\n           Dst IP: %s\n", src_ip, dst_ip);
        
        const u_char* next_hdr_ptr = l3_packet + l3_header_len;
        while (transport_protocol == IPPROTO_HOPOPTS || transport_protocol == IPPROTO_ROUTING || transport_protocol == IPPROTO_FRAGMENT || transport_protocol == IPPROTO_DSTOPTS) {
            struct ip6_ext { uint8_t ip6e_nxt; uint8_t ip6e_len; } *ext_hdr = (struct ip6_ext*)next_hdr_ptr;
            transport_protocol = ext_hdr->ip6e_nxt;
            int ext_len = (ext_hdr->ip6e_len + 1) * 8;
            l3_header_len += ext_len;
            next_hdr_ptr += ext_len;
            if (header->caplen < eth_offset + l3_header_len) { goto L7_ANALYSIS; }
        }

        if (is_detailed) {
            uint32_t flow_info = ntohl(ip6_header->ip6_flow);
            printf("    Next Header: %s (%d) | Hop Limit: %d | Payload Length: %d\n", get_known_port_service(0, transport_protocol), transport_protocol, ip6_header->ip6_ctlun.ip6_un1.ip6_un1_hlim, ntohs(ip6_header->ip6_ctlun.ip6_un1.ip6_un1_plen));
            printf("    Traffic Class: 0x%02x | Flow Label: 0x%05x\n", (uint8_t)(flow_info >> 20), (uint32_t)(flow_info & 0xFFFFF));
        }
    } else if (ether_type == ETHERTYPE_ARP) {
        if (header->caplen < eth_offset + sizeof(struct ether_arp)) { goto L7_ANALYSIS; }
        const struct ether_arp *arp_header = (struct ether_arp *)(l3_packet);
        char sender_ip[INET_ADDRSTRLEN], target_ip[INET_ADDRSTRLEN];
        inet_ntop(AF_INET, arp_header->arp_spa, sender_ip, INET_ADDRSTRLEN);
        inet_ntop(AF_INET, arp_header->arp_tpa, target_ip, INET_ADDRSTRLEN);
        printf("L3 (ARP): Operation: %s (%d) | Sender IP: %s | Target IP: %s\n", ntohs(arp_header->ea_hdr.ar_op) == ARPOP_REQUEST ? "Request" : "Reply", ntohs(arp_header->ea_hdr.ar_op), sender_ip, target_ip);
        if(is_detailed) {
            printf("    Sender MAC: %02x:%02x:%02x:%02x:%02x:%02x | Target MAC: %02x:%02x:%02x:%02x:%02x:%02x\n", arp_header->arp_sha[0], arp_header->arp_sha[1], arp_header->arp_sha[2], arp_header->arp_sha[3], arp_header->arp_sha[4], arp_header->arp_sha[5], arp_header->arp_tha[0], arp_header->arp_tha[1], arp_header->arp_tha[2], arp_header->arp_tha[3], arp_header->arp_tha[4], arp_header->arp_tha[5]);
            printf("    HW Type: %d | Proto Type: 0x%04x | HW Len: %d | Proto Len: %d\n", ntohs(arp_header->ea_hdr.ar_hrd), ntohs(arp_header->ea_hdr.ar_pro), arp_header->ea_hdr.ar_hln, arp_header->ea_hdr.ar_pln);
        }
    }

L7_ANALYSIS:
    const u_char *l4_packet = l3_packet + l3_header_len;
    unsigned int l4_header_len = 0;

    if (transport_protocol == IPPROTO_TCP) {
        if (header->caplen < eth_offset + l3_header_len + sizeof(struct tcphdr)) { goto PAYLOAD_ANALYSIS; }
        const struct tcphdr *tcp_header = (struct tcphdr *)(l4_packet);
        l4_header_len = tcp_header->th_off * 4;
        if(l4_header_len < 20) { goto PAYLOAD_ANALYSIS; }
        src_port = ntohs(tcp_header->th_sport);
        dst_port = ntohs(tcp_header->th_dport);
        printf("L4 (TCP): Src Port: %d (%s) | Dst Port: %d (%s) | Seq: %u | Ack: %u\n", src_port, get_known_port_service(src_port, transport_protocol), dst_port, get_known_port_service(dst_port, transport_protocol), ntohl(tcp_header->th_seq), ntohl(tcp_header->th_ack));
        if (is_detailed) {
            printf("    Flags: [%s%s%s%s%s%s] | Window: %d | Checksum: 0x%04x | Header Length: %u bytes\n", (tcp_header->th_flags & TH_SYN) ? "SYN " : "", (tcp_header->th_flags & TH_ACK) ? "ACK " : "", (tcp_header->th_flags & TH_FIN) ? "FIN " : "", (tcp_header->th_flags & TH_RST) ? "RST " : "", (tcp_header->th_flags & TH_PUSH) ? "PSH " : "", (tcp_header->th_flags & TH_URG) ? "URG " : "", ntohs(tcp_header->th_win), ntohs(tcp_header->th_sum), l4_header_len);
        }
    } else if (transport_protocol == IPPROTO_UDP) {
        if (header->caplen < eth_offset + l3_header_len + sizeof(struct udphdr)) { goto PAYLOAD_ANALYSIS; }
        const struct udphdr *udp_header = (struct udphdr *)(l4_packet);
        l4_header_len = sizeof(struct udphdr);
        src_port = ntohs(udp_header->uh_sport);
        dst_port = ntohs(udp_header->uh_dport);
        printf("L4 (UDP): Src Port: %d (%s) | Dst Port: %d (%s) | Length: %d | Checksum: 0x%04x\n", src_port, get_known_port_service(src_port, transport_protocol), dst_port, get_known_port_service(dst_port, transport_protocol), ntohs(udp_header->uh_ulen), ntohs(udp_header->uh_sum));
    }

PAYLOAD_ANALYSIS:
    const u_char *payload = l4_packet + l4_header_len;
    int payload_len = header->caplen - (eth_offset + l3_header_len + l4_header_len);
    if (payload_len < 0) payload_len = 0;

    if (payload_len > 0) {
        printf("L7 (Payload): %d bytes\n", payload_len);
        if (is_detailed) {
            printf("Full Packet Hex Dump:\n");
            print_hex_ascii_dump(packet, header->caplen);
        } else {
            printf("Payload Hex Dump (first %d bytes):\n", MAX_PAYLOAD_DUMP);
            print_hex_ascii_dump(payload, payload_len);
        }
    }

    if (is_detailed) {
        printf("%s\n", separator);
    } else {
        printf("\n");
    }
}