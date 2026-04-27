# Makefile for C-Shark Packet Sniffer (Modular Version)

# Compiler and flags
CC = gcc
# ADDED -D_DEFAULT_SOURCE to enable legacy type definitions (u_int, u_char, etc.)
CFLAGS = -Wall -Wextra -std=c99 -g -D_DEFAULT_SOURCE

LDFLAGS = -lpcap

# The final executable name
TARGET = cshark

# Source files
SOURCES = cshark.c sniffer.c dissector.c session.c utils.c

# Object files are derived from source files
OBJECTS = $(SOURCES:.c=.o)

# Default target
all: $(TARGET)

# Rule to link the final executable
$(TARGET): $(OBJECTS)
	$(CC) $(CFLAGS) -o $(TARGET) $(OBJECTS) $(LDFLAGS)

# Generic rule to compile .c files into .o files
%.o: %.c *.h
	$(CC) $(CFLAGS) -c $< -o $@

# Rule to clean up the build directory
clean:
	rm -f $(TARGET) $(OBJECTS)

.PHONY: all clean