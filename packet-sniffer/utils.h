// utils.h
#ifndef UTILS_H
#define UTILS_H

#include "cshark.h"

void print_main_banner();
char* select_device();
void cleanup();
const char* get_known_port_service(int port, int protocol);
void print_hex_ascii_dump(const u_char *data, int len);

#endif // UTILS_H