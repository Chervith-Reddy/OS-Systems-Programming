// cshark.c
#include "cshark.h"

// Main menu and application entry point.
void main_menu(char *dev) {
    int choice = 0;
    char input_buf[16];

    while (1) {
        printf("\n[C-Shark] Interface '%s' selected. What's next?\n\n", dev);
        printf("  1. Start Sniffing (All Packets)\n");
        printf("  2. Start Sniffing (With Filters)\n");
        printf("  3. Inspect Last Session\n");
        printf("  4. Exit C-Shark\n\n");
        printf("Select an option (1-4): ");

        if (fgets(input_buf, sizeof(input_buf), stdin) == NULL) {
            printf("\n[C-Shark] EOF detected. Exiting gracefully.\n");
            break;
        }

        if (sscanf(input_buf, "%d", &choice) != 1) {
            choice = 0;
        }

        switch (choice) {
            case 1:
                start_sniffing(dev, NULL);
                break;
            case 2: {
                int filter_choice = 0;
                printf("\n--- Select a Filter ---\n");
                printf("  1. TCP\n  2. UDP\n  3. HTTP (port 80)\n  4. HTTPS (port 443)\n  5. DNS (port 53)\n  6. ARP\n");
                printf("Select a filter (1-6): ");
                if (fgets(input_buf, sizeof(input_buf), stdin) == NULL) break;
                sscanf(input_buf, "%d", &filter_choice);

                const char* filter = NULL;
                switch(filter_choice) {
                    case 1: filter = "tcp"; break;
                    case 2: filter = "udp"; break;
                    case 3: filter = "tcp port 80"; break;
                    case 4: filter = "tcp port 443"; break;
                    case 5: filter = "udp port 53"; break;
                    case 6: filter = "arp"; break;
                    default: printf("\nInvalid filter choice. Returning to main menu.\n"); continue;
                }
                start_sniffing(dev, filter);
                break;
            }
            case 3:
                inspect_session();
                break;
            case 4:
                printf("\n[C-Shark] Exiting. Thank you for sniffing!\n");
                return;
            default:
                printf("\nInvalid choice. Please enter a number between 1 and 4.\n");
                break;
        }
    }
}

int main() {
    signal(SIGINT, sigint_handler);
    atexit(cleanup);
    print_main_banner();

    char *dev = select_device();
    if (!dev) {
        fprintf(stderr, "Error: Could not select a device. Exiting.\n");
        return 1;
    }

    main_menu(dev);
    free(dev);

    return 0;
}