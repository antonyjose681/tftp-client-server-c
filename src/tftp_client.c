/*
 * Project: Trivial File Transfer Protocol (TFTP - RFC 1350)
 * Author: antonyjose681
 * File: src/tftp_client.c
 * Description: Interactive RFC 1350 TFTP client. Supports command-line
 *              server auto-connection and interactive commands: connect,
 *              get, put, mode (netascii/octet), status, help, and bye/quit/exit.
 *              Uses a fresh ephemeral UDP socket per transfer and dynamically
 *              locks onto the server worker's assigned TID port.
 */

#define _POSIX_C_SOURCE 200809L

#include "tftp_client.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <getopt.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

typedef struct {
    int printed_any;
    int hashes_printed;
} progress_state_t;

static uint64_t monotonic_ms(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0;
    }
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

static const char *path_basename(const char *path)
{
    const char *slash = strrchr(path, '/');
    return (slash && slash[1] != '\0') ? slash + 1 : path;
}

static void client_progress_cb(uint16_t block, size_t total_bytes, void *ctx)
{
    progress_state_t *st = (progress_state_t *)ctx;
    (void)total_bytes;
    if (!st) {
        return;
    }
    if (block <= 50 || (block % 10 == 0 && st->hashes_printed < 80)) {
        putchar('#');
        fflush(stdout);
        st->printed_any = 1;
        st->hashes_printed++;
    }
}

static void print_usage(const char *prog)
{
    printf("Usage: %s [OPTIONS] [server-ip [port]]\n"
           "\n"
           "RFC 1350 Interactive TFTP Client\n"
           "\n"
           "Options:\n"
           "  -m, --mode <mode>       Initial transfer mode: netascii | octet (default: netascii)\n"
           "  -T, --timeout <ms>      Packet timeout in milliseconds (default: %d)\n"
           "  -r, --retries <count>   Max retransmission attempts (default: %d)\n"
           "  -h, --help              Display this help message\n",
           prog, TFTP_DEFAULT_TIMEOUT_SEC * 1000, TFTP_DEFAULT_MAX_RETRIES);
}

void tftp_client_init(tftp_client_t *client)
{
    memset(client, 0, sizeof(*client));
    client->connected = 0;
    client->server_port = TFTP_DEFAULT_PORT;
    client->mode = TFTP_MODE_NETASCII;
    client->timeout_ms = TFTP_DEFAULT_TIMEOUT_SEC * 1000;
    client->max_retries = TFTP_DEFAULT_MAX_RETRIES;
}

int tftp_client_connect(tftp_client_t *client, const char *ip, uint16_t port)
{
    const char *resolved_ip = ip;
    if (!ip || ip[0] == '\0') {
        printf("ERROR: Missing server IP address\n");
        return -1;
    }
    if (strcasecmp(ip, "localhost") == 0) {
        resolved_ip = "127.0.0.1";
    }
    if (!tftp_validate_ip(resolved_ip)) {
        printf("ERROR: Invalid IPv4 address '%s'\n", ip);
        return -1;
    }
    if (port == 0) {
        printf("ERROR: Invalid port number\n");
        return -1;
    }

    memset(&client->server_addr, 0, sizeof(client->server_addr));
    client->server_addr.sin_family = AF_INET;
    client->server_addr.sin_port = htons(port);
    inet_pton(AF_INET, resolved_ip, &client->server_addr.sin_addr);

    snprintf(client->server_ip, sizeof(client->server_ip), "%s", resolved_ip);
    client->server_port = port;
    client->connected = 1;

    printf("INFO: Connected to server %s:%u\n", client->server_ip, client->server_port);
    return 0;
}

void tftp_client_disconnect(tftp_client_t *client)
{
    if (client->connected) {
        client->connected = 0;
        printf("INFO: Disconnected from %s:%u\n", client->server_ip, client->server_port);
    }
}

int tftp_client_set_mode(tftp_client_t *client, const char *mode_str)
{
    if (!mode_str || mode_str[0] == '\0') {
        printf("INFO: Transfer Mode: %s\n", tftp_mode_to_string(client->mode));
        return 0;
    }
    if (strcasecmp(mode_str, "binary") == 0) {
        client->mode = TFTP_MODE_OCTET;
        printf("INFO: Transfer Mode set to octet\n");
        return 0;
    }
    if (strcasecmp(mode_str, "ascii") == 0) {
        client->mode = TFTP_MODE_NETASCII;
        printf("INFO: Transfer Mode set to netascii\n");
        return 0;
    }

    tftp_mode_t parsed = tftp_parse_mode(mode_str);
    if (parsed == TFTP_MODE_MAIL) {
        printf("ERROR: Mail mode is obsolete per RFC 1350 and not supported\n");
        return -1;
    }
    if (parsed == TFTP_MODE_INVALID) {
        printf("ERROR: Invalid mode '%s'. Supported modes: netascii, octet\n", mode_str);
        return -1;
    }

    client->mode = parsed;
    printf("INFO: Transfer Mode set to %s\n", tftp_mode_to_string(client->mode));
    return 0;
}

int tftp_client_get(tftp_client_t *client, const char *remote_file, const char *local_file)
{
    if (!client->connected) {
        printf("ERROR: Not connected to server\n");
        return -1;
    }
    if (!remote_file || remote_file[0] == '\0') {
        printf("Usage: get <remote-file> [local-file]\n");
        return -1;
    }

    const char *dest_path = (local_file && local_file[0] != '\0')
                                ? local_file
                                : path_basename(remote_file);

    uint8_t rrq_pkt[TFTP_MAX_PACKET_SIZE];
    ssize_t rrq_len = tftp_pack_request(rrq_pkt, sizeof(rrq_pkt), TFTP_OP_RRQ,
                                        remote_file, tftp_mode_to_string(client->mode));
    if (rrq_len < 0) {
        printf("ERROR: Invalid filename or mode for RRQ\n");
        return -1;
    }

    /* Fresh ephemeral UDP socket per transfer (RFC 1350 unique client TID) */
    int sockfd = socket(AF_INET, SOCK_DGRAM, 0);
    if (sockfd < 0) {
        perror("ERROR: socket");
        return -1;
    }

    printf("INFO: File: %s\n", remote_file);
    printf("INFO: Transfer Mode: %s\n", tftp_mode_to_string(client->mode));

    progress_state_t prog = {0, 0};
    tftp_transfer_opts_t opts;
    tftp_default_opts(&opts);
    opts.timeout_ms = client->timeout_ms;
    opts.max_retries = client->max_retries;
    opts.progress_cb = client_progress_cb;
    opts.progress_ctx = &prog;

    /* Copy main server address so server_addr port stays intact for future commands */
    struct sockaddr_in transfer_peer = client->server_addr;
    tftp_transfer_result_t res;

    int rc = tftp_receive_file(sockfd, &transfer_peer, sizeof(transfer_peer),
                               NULL, dest_path, client->mode, 1,
                               rrq_pkt, (size_t)rrq_len, &opts, &res);
    close(sockfd);

    if (prog.printed_any) {
        putchar('\n');
    }

    if (rc == 0) {
        printf("INFO: File receive successful (%zu bytes in %zu block(s))\n",
               res.total_bytes, res.total_blocks);
        return 0;
    }

    printf("ERROR: %s\n", res.error_msg[0] ? res.error_msg : "File receive failed");
    return -1;
}

int tftp_client_put(tftp_client_t *client, const char *local_file, const char *remote_file)
{
    if (!client->connected) {
        printf("ERROR: Not connected to server\n");
        return -1;
    }
    if (!local_file || local_file[0] == '\0') {
        printf("Usage: put <local-file> [remote-file]\n");
        return -1;
    }

    struct stat st;
    if (stat(local_file, &st) != 0) {
        printf("ERROR: Local file '%s': %s\n", local_file, strerror(errno));
        return -1;
    }
    if (!S_ISREG(st.st_mode)) {
        printf("ERROR: '%s' is not a regular file\n", local_file);
        return -1;
    }

    FILE *fp = fopen(local_file, "rb");
    if (!fp) {
        printf("ERROR: Cannot open '%s': %s\n", local_file, strerror(errno));
        return -1;
    }

    const char *target_name = (remote_file && remote_file[0] != '\0')
                                  ? remote_file
                                  : path_basename(local_file);

    uint8_t wrq_pkt[TFTP_MAX_PACKET_SIZE];
    ssize_t wrq_len = tftp_pack_request(wrq_pkt, sizeof(wrq_pkt), TFTP_OP_WRQ,
                                        target_name, tftp_mode_to_string(client->mode));
    if (wrq_len < 0) {
        fclose(fp);
        printf("ERROR: Invalid filename or mode for WRQ\n");
        return -1;
    }

    int sockfd = socket(AF_INET, SOCK_DGRAM, 0);
    if (sockfd < 0) {
        fclose(fp);
        perror("ERROR: socket");
        return -1;
    }

    printf("INFO: File: %s\n", local_file);
    printf("INFO: Transfer Mode: %s\n", tftp_mode_to_string(client->mode));

    /* Handshake: send WRQ to server main port and wait for ACK(0) from child TID port */
    struct sockaddr_in transfer_peer;
    socklen_t transfer_peer_len = sizeof(transfer_peer);
    uint8_t rx_pkt[TFTP_MAX_PACKET_SIZE];
    int handshake_ok = 0;

    for (int attempt = 0; attempt <= client->max_retries && !handshake_ok; attempt++) {
        ssize_t sent = sendto(sockfd, wrq_pkt, (size_t)wrq_len, 0,
                              (const struct sockaddr *)&client->server_addr,
                              sizeof(client->server_addr));
        if (sent != wrq_len) {
            printf("ERROR: Failed to send WRQ: %s\n", strerror(errno));
            close(sockfd);
            fclose(fp);
            return -1;
        }

        uint64_t deadline = monotonic_ms() + (uint64_t)client->timeout_ms;

        for (;;) {
            uint64_t now = monotonic_ms();
            int remaining_ms = (now < deadline) ? (int)(deadline - now) : 0;

            struct sockaddr_in from_addr;
            socklen_t from_len = sizeof(from_addr);
            ssize_t rx_len = tftp_recvfrom_timeout(sockfd, rx_pkt, sizeof(rx_pkt),
                                                   &from_addr, &from_len, remaining_ms);
            if (rx_len < 0) {
                if (errno == ETIMEDOUT) {
                    break; /* Retry WRQ */
                }
                printf("ERROR: WRQ receive failed: %s\n", strerror(errno));
                close(sockfd);
                fclose(fp);
                return -1;
            }

            /* Accept reply from same server IP (different port = child worker TID) */
            if (from_addr.sin_addr.s_addr != client->server_addr.sin_addr.s_addr) {
                tftp_send_error(sockfd, &from_addr, from_len,
                                TFTP_ERR_UNKNOWN_TID, "Unknown transfer ID");
                continue;
            }

            if (rx_len < TFTP_HEADER_SIZE) {
                continue;
            }

            uint16_t op = tftp_read_u16(rx_pkt);
            if (op == TFTP_OP_ERROR) {
                tftp_error_code_t ec = TFTP_ERR_NOT_DEFINED;
                char msg[TFTP_MAX_ERRMSG] = {0};
                tftp_parse_error(rx_pkt, (size_t)rx_len, &ec, msg, sizeof(msg));
                printf("ERROR: %s\n", msg[0] ? msg : tftp_error_string(ec));
                close(sockfd);
                fclose(fp);
                return -1;
            }

            if (op == TFTP_OP_ACK && tftp_read_u16(rx_pkt + 2) == 0) {
                transfer_peer = from_addr;
                transfer_peer_len = from_len;
                handshake_ok = 1;
                break;
            }
        }
    }

    if (!handshake_ok) {
        printf("ERROR: WRQ timed out waiting for server ACK\n");
        close(sockfd);
        fclose(fp);
        return -1;
    }

    progress_state_t prog = {0, 0};
    tftp_transfer_opts_t opts;
    tftp_default_opts(&opts);
    opts.timeout_ms = client->timeout_ms;
    opts.max_retries = client->max_retries;
    opts.progress_cb = client_progress_cb;
    opts.progress_ctx = &prog;

    tftp_transfer_result_t res;
    int rc = tftp_send_file(sockfd, &transfer_peer, transfer_peer_len,
                            fp, client->mode, &opts, &res);

    close(sockfd);
    fclose(fp);

    if (prog.printed_any) {
        putchar('\n');
    }

    if (rc == 0) {
        printf("INFO: File transfer successful (%zu bytes in %zu block(s))\n",
               res.total_bytes, res.total_blocks);
        return 0;
    }

    printf("ERROR: %s\n", res.error_msg[0] ? res.error_msg : "File transfer failed");
    return -1;
}

void tftp_client_print_help(void)
{
    printf("connect <server-ip> [port]       : Connect to server (default port %d)\n"
           "get <remote-file> [local-file]   : Receive a file from server\n"
           "put <local-file> [remote-file]   : Send a file to the server\n"
           "mode [netascii | octet]          : View or set transfer mode\n"
           "status                           : Show current connection and transfer settings\n"
           "help                             : Display this help menu\n"
           "bye / quit / exit                : Close session and exit the application\n",
           TFTP_DEFAULT_PORT);
}

void tftp_client_print_status(const tftp_client_t *client)
{
    if (client->connected) {
        printf("Connected to : %s:%u\n", client->server_ip, client->server_port);
    } else {
        printf("Connected to : (not connected)\n");
    }
    printf("Transfer mode: %s\n", tftp_mode_to_string(client->mode));
    printf("Timeout      : %d ms\n", client->timeout_ms);
    printf("Max retries  : %d\n", client->max_retries);
}

/*
 * Process one interactive command line.
 * Returns 1 if the user requested to exit, 0 otherwise.
 */
int tftp_client_process_command(tftp_client_t *client, const char *line)
{
    char cmd[64] = {0};
    char arg1[256] = {0};
    char arg2[256] = {0};
    char extra[32] = {0};

    if (!line) {
        return 0;
    }

    int count = sscanf(line, "%63s %255s %255s %31s", cmd, arg1, arg2, extra);
    if (count <= 0) {
        return 0; /* Blank line */
    }

    if (strcmp(cmd, "connect") == 0) {
        if (count < 2 || count > 3) {
            printf("Usage: connect <server-ip> [port]\n");
            return 0;
        }
        uint16_t port = TFTP_DEFAULT_PORT;
        if (count == 3) {
            char *endptr = NULL;
            long val = strtol(arg2, &endptr, 10);
            if (!endptr || *endptr != '\0' || val <= 0 || val > 65535) {
                printf("ERROR: Invalid port '%s'\n", arg2);
                return 0;
            }
            port = (uint16_t)val;
        }
        tftp_client_connect(client, arg1, port);
        return 0;
    }

    if (strcmp(cmd, "get") == 0) {
        if (count < 2 || count > 3) {
            printf("Usage: get <remote-file> [local-file]\n");
            return 0;
        }
        tftp_client_get(client, arg1, (count == 3) ? arg2 : NULL);
        return 0;
    }

    if (strcmp(cmd, "put") == 0) {
        if (count < 2 || count > 3) {
            printf("Usage: put <local-file> [remote-file]\n");
            return 0;
        }
        tftp_client_put(client, arg1, (count == 3) ? arg2 : NULL);
        return 0;
    }

    if (strcmp(cmd, "mode") == 0) {
        if (count > 2) {
            printf("Usage: mode [netascii | octet]\n");
            return 0;
        }
        tftp_client_set_mode(client, (count == 2) ? arg1 : NULL);
        return 0;
    }

    if (strcmp(cmd, "status") == 0) {
        tftp_client_print_status(client);
        return 0;
    }

    if (strcmp(cmd, "help") == 0 || strcmp(cmd, "?") == 0) {
        tftp_client_print_help();
        return 0;
    }

    if (strcmp(cmd, "bye") == 0 || strcmp(cmd, "quit") == 0 || strcmp(cmd, "exit") == 0) {
        tftp_client_disconnect(client);
        return 1;
    }

    printf("Invalid command\n");
    return 0;
}

int main(int argc, char *argv[])
{
    tftp_client_t client;
    tftp_client_init(&client);

    static const struct option long_opts[] = {
        {"mode",    required_argument, NULL, 'm'},
        {"timeout", required_argument, NULL, 'T'},
        {"retries", required_argument, NULL, 'r'},
        {"help",    no_argument,       NULL, 'h'},
        {NULL,      0,                 NULL, 0}
    };

    int opt;
    while ((opt = getopt_long(argc, argv, "m:T:r:h", long_opts, NULL)) != -1) {
        switch (opt) {
        case 'm':
            if (tftp_client_set_mode(&client, optarg) != 0) {
                return EXIT_FAILURE;
            }
            break;
        case 'T': {
            long val = strtol(optarg, NULL, 10);
            if (val <= 0 || val > 60000) {
                fprintf(stderr, "ERROR: Invalid timeout '%s'\n", optarg);
                return EXIT_FAILURE;
            }
            client.timeout_ms = (int)val;
            break;
        }
        case 'r': {
            long val = strtol(optarg, NULL, 10);
            if (val < 0 || val > 50) {
                fprintf(stderr, "ERROR: Invalid retries '%s'\n", optarg);
                return EXIT_FAILURE;
            }
            client.max_retries = (int)val;
            break;
        }
        case 'h':
            print_usage(argv[0]);
            return EXIT_SUCCESS;
        default:
            print_usage(argv[0]);
            return EXIT_FAILURE;
        }
    }

    int interactive = isatty(STDIN_FILENO);

    printf("Type help to get supported features\n");

    /* Optional positional arguments: ./tftp_client <server-ip> [port] */
    if (optind < argc) {
        const char *ip = argv[optind];
        uint16_t port = TFTP_DEFAULT_PORT;
        if (optind + 1 < argc) {
            char *endptr = NULL;
            long val = strtol(argv[optind + 1], &endptr, 10);
            if (!endptr || *endptr != '\0' || val <= 0 || val > 65535) {
                fprintf(stderr, "ERROR: Invalid port '%s'\n", argv[optind + 1]);
                return EXIT_FAILURE;
            }
            port = (uint16_t)val;
        }
        tftp_client_connect(&client, ip, port);
    }

    char line[512];
    for (;;) {
        if (interactive) {
            printf("tftp> ");
            fflush(stdout);
        }
        if (!fgets(line, sizeof(line), stdin)) {
            if (interactive) {
                putchar('\n');
            }
            tftp_client_disconnect(&client);
            break;
        }

        line[strcspn(line, "\r\n")] = '\0';

        if (tftp_client_process_command(&client, line)) {
            break;
        }
    }

    return EXIT_SUCCESS;
}
