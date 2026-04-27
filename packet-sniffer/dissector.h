// dissector.h
#ifndef DISSECTOR_H
#define DISSECTOR_H

#include "cshark.h"

void print_packet_analysis(const struct captured_packet *p, int is_detailed);

#endif // DISSECTOR_H