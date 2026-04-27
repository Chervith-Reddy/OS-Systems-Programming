// session.h
#ifndef SESSION_H
#define SESSION_H

#include "cshark.h"

void inspect_session();
void free_last_session();
struct captured_packet* store_packet(const struct pcap_pkthdr *header, const u_char *data);
unsigned int get_session_packet_count();

#endif // SESSION_H