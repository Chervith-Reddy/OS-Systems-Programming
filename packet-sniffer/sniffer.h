// sniffer.h
#ifndef SNIFFER_H
#define SNIFFER_H

#include "cshark.h"

extern pcap_t *pcap_handle;

void start_sniffing(char *dev, const char *filter_str);
void sigint_handler(int signum);

#endif // SNIFFER_H