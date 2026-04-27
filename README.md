# OS & Systems Programming

Three systems programming projects in C covering kernel development, network packet analysis, and multi-threaded concurrency.

## Projects

### 1. xv6 Kernel Enhancements (`xv6-kernel/`)

Extended the MIT xv6 RISC-V operating system kernel with:
- **Custom system call** (`getreadcount`) to track `read()` invocations across processes
- **Completely Fair Scheduler (CFS)** replacing the default round-robin scheduler, achieving fair CPU time distribution across concurrent processes

**Build & Run:**
```bash
cd xv6-kernel
make qemu
```

---

### 2. CShark — Packet Sniffer (`packet-sniffer/`)

A command-line network packet sniffer built with `libpcap`, inspired by Wireshark. Features:
- Live packet capture on any network interface
- Protocol dissection for **Ethernet, IPv4, IPv6, TCP, UDP**
- Session recording with packet storage and detailed inspection
- Hex + ASCII payload dumps
- Known port/service identification

**Build & Run:**
```bash
cd packet-sniffer
make
sudo ./cshark
```

---

### 3. Bakery Simulation (`bakery-simulation/`)

A multi-threaded concurrency simulation of a bakery using POSIX threads. Features:
- **Customer and Chef threads** with state machine lifecycle management
- **Mutex and condition variable** synchronization (no busy-waiting)
- FIFO queue management for seating, baking, and payment
- Capacity constraints (25 max inside, 4 sofa seats, 4 chefs)
- Virtual time-driven simulation with deterministic ordering

**Build & Run:**
```bash
cd bakery-simulation
gcc -pthread -o bakery bakery.c
./bakery < input.txt
```

## Tech Stack
- **Language:** C
- **Kernel:** xv6 (RISC-V), QEMU
- **Networking:** libpcap, raw sockets
- **Concurrency:** POSIX threads, mutex, condition variables
