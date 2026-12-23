/*
 * Project: Trivial File Transfer Protocol (TFTP - RFC 1350)
 * Author: antonyjose681
 * File: src/tftp_server.c
 * Description: Concurrent UDP TFTP server. Listens on the configured port
 *              (default 6969), forks a dedicated child process per RRQ/WRQ
 *              request, binds each transfer to a unique Transfer ID (TID)
 *              port starting from 20000, enforces root-directory sandboxing,
 *              and returns standard RFC 1350 ERROR packets on failure.
 */

#define _POSIX_C_SOURCE 200809L

#include "tftp_server.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <getopt.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static volatile sig_atomic_t g_running = 1;

static void handle_sigchld(int sig)
{
    int saved_errno = errno;
    (void)sig;
    while (waitpid(-1, NULL, WNOHANG) > 0) {
        /* Reap all exited transfer worker children */
    }
    errno = saved_errno;
}

static void handle_sigterm(int sig)
{
    (void)sig;
    g_running = 0;
}

static void server_log(const tftp_server_config_t *cfg, int is_verbose,
                       const char *fmt, ...)
{
    va_list args;
    if (cfg->quiet) {
        return;
    }
    if (is_verbose && !cfg->verbose) {
        return;
    }
    va_start(args, fmt);
    vfprintf(stdout, fmt, args);
    va_end(args);
    fflush(stdout);
}

static void print_usage(const char *prog)
{
    printf("Usage: %s [OPTIONS]\n"
           "\n"
           "RFC 1350 Concurrent TFTP Server\n"
           "\n"
           "Options:\n"
           "  -p, --port <port>       Listening UDP port (default: %d)\n"
           "  -d, --dir <path>        Root directory for serving/storing files (default: .)\n"
           "  -t, --tid-start <port>  Starting per-transfer TID port (default: %d)\n"
           "  -T, --timeout <ms>      Packet timeout in milliseconds (default: %d)\n"
           "  -r, --retries <count>   Max retransmission attempts (default: %d)\n"
           "  -o, --overwrite         Allow WRQ (put) to overwrite existing files\n"
           "  -v, --verbose           Enable verbose transfer logging\n"
           "  -q, --quiet             Suppress stdout logs (ideal for background mode)\n"
           "  -h, --help              Display this help message\n",
           prog, TFTP_DEFAULT_PORT, TFTP_TID_PORT_START,
           TFTP_DEFAULT_TIMEOUT_SEC * 1000, TFTP_DEFAULT_MAX_RETRIES);
}

void tftp_server_default_config(tftp_server_config_t *config)
{
    memset(config, 0, sizeof(*config));
    config->port = TFTP_DEFAULT_PORT;
    config->tid_port_start = TFTP_TID_PORT_START;
    snprintf(config->root_dir, sizeof(config->root_dir), ".");
    config->timeout_ms = TFTP_DEFAULT_TIMEOUT_SEC * 1000;
    config->max_retries = TFTP_DEFAULT_MAX_RETRIES;
    config->allow_overwrite = 0;
    config->verbose = 0;
    config->quiet = 0;
}

int tftp_server_bind_tid_socket(uint16_t preferred_port, uint16_t *bound_port_out)
{
    int sockfd = socket(AF_INET, SOCK_DGRAM, 0);
    if (sockfd < 0) {
        return -1;
    }

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_ANY);

    /* Try sequential TID ports starting from preferred_port */
    for (int offset = 0; offset < 100; offset++) {
        uint32_t raw = (uint32_t)preferred_port + (uint32_t)offset;
        uint16_t candidate = (raw <= TFTP_TID_PORT_MAX)
                                 ? (uint16_t)raw
                                 : (uint16_t)(TFTP_TID_PORT_START +
                                              ((raw - TFTP_TID_PORT_START) %
                                               (TFTP_TID_PORT_MAX - TFTP_TID_PORT_START + 1)));
        addr.sin_port = htons(candidate);
        if (bind(sockfd, (struct sockaddr *)&addr, sizeof(addr)) == 0) {
            if (bound_port_out) {
                *bound_port_out = candidate;
            }
            return sockfd;
        }
        if (errno != EADDRINUSE) {
            close(sockfd);
            return -1;
        }
    }

    /* Fallback to OS-assigned ephemeral port if range is busy */
    addr.sin_port = htons(0);
    if (bind(sockfd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        close(sockfd);
        return -1;
    }

    if (bound_port_out) {
        struct sockaddr_in actual;
        socklen_t actual_len = sizeof(actual);
        if (getsockname(sockfd, (struct sockaddr *)&actual, &actual_len) == 0) {
            *bound_port_out = ntohs(actual.sin_port);
        } else {
            *bound_port_out = 0;
        }
    }
    return sockfd;
}

static tftp_error_code_t errno_to_tftp_error(int err_num)
{
    switch (err_num) {
    case ENOENT:
        return TFTP_ERR_FILE_NOT_FOUND;
    case EACCES:
    case EPERM:
    case EROFS:
    case EISDIR:
        return TFTP_ERR_ACCESS_VIOLATION;
    case ENOSPC:
    case EDQUOT:
        return TFTP_ERR_DISK_FULL;
    case EEXIST:
        return TFTP_ERR_FILE_EXISTS;
    default:
        return TFTP_ERR_NOT_DEFINED;
    }
}

void tftp_server_handle_request(int tid_sockfd, uint16_t bound_tid_port,
                                const struct sockaddr_in *client_addr,
                                socklen_t client_len,
                                const uint8_t *req_buf, size_t req_len,
                                const tftp_server_config_t *config)
{
    tftp_opcode_t op;
    char filename[TFTP_MAX_FILENAME + 1];
    char mode_str[TFTP_MAX_MODE];
    char full_path[PATH_MAX];
    char client_ip[INET_ADDRSTRLEN];
    uint16_t client_port = ntohs(client_addr->sin_port);

    inet_ntop(AF_INET, &client_addr->sin_addr, client_ip, sizeof(client_ip));

    if (tftp_parse_request(req_buf, req_len, &op, filename, sizeof(filename),
                           mode_str, sizeof(mode_str)) != 0) {
        tftp_send_error(tid_sockfd, client_addr, client_len,
                        TFTP_ERR_ILLEGAL_OP, "Malformed TFTP request");
        server_log(config, 0, "[TID %u] Rejected malformed request from %s:%u\n",
                   bound_tid_port, client_ip, client_port);
        return;
    }

    tftp_mode_t mode = tftp_parse_mode(mode_str);
    if (mode == TFTP_MODE_MAIL) {
        tftp_send_error(tid_sockfd, client_addr, client_len,
                        TFTP_ERR_ILLEGAL_OP,
                        "Mail mode is obsolete per RFC 1350 and not supported");
        server_log(config, 0, "[TID %u] Rejected mail mode from %s:%u\n",
                   bound_tid_port, client_ip, client_port);
        return;
    }
    if (mode == TFTP_MODE_INVALID) {
        tftp_send_error(tid_sockfd, client_addr, client_len,
                        TFTP_ERR_ILLEGAL_OP, "Unsupported transfer mode");
        server_log(config, 0, "[TID %u] Rejected unknown mode '%s' from %s:%u\n",
                   bound_tid_port, mode_str, client_ip, client_port);
        return;
    }

    if (tftp_sanitize_path(config->root_dir, filename, full_path, sizeof(full_path)) != 0) {
        tftp_send_error(tid_sockfd, client_addr, client_len,
                        TFTP_ERR_ACCESS_VIOLATION, "Access violation: invalid file path");
        server_log(config, 0, "[TID %u] Blocked path traversal '%s' from %s:%u\n",
                   bound_tid_port, filename, client_ip, client_port);
        return;
    }

    tftp_transfer_opts_t opts;
    tftp_default_opts(&opts);
    opts.timeout_ms = config->timeout_ms;
    opts.max_retries = config->max_retries;

    tftp_transfer_result_t res;

    if (op == TFTP_OP_RRQ) {
        struct stat st;
        if (stat(full_path, &st) != 0) {
            tftp_error_code_t ec = errno_to_tftp_error(errno);
            tftp_send_error(tid_sockfd, client_addr, client_len, ec, tftp_error_string(ec));
            server_log(config, 0, "[TID %u] RRQ '%s' failed: %s\n",
                       bound_tid_port, filename, tftp_error_string(ec));
            return;
        }
        if (!S_ISREG(st.st_mode)) {
            tftp_send_error(tid_sockfd, client_addr, client_len,
                            TFTP_ERR_ACCESS_VIOLATION, "Access violation: not a regular file");
            server_log(config, 0, "[TID %u] RRQ '%s' rejected: not a regular file\n",
                       bound_tid_port, filename);
            return;
        }

        FILE *fp = fopen(full_path, "rb");
        if (!fp) {
            tftp_error_code_t ec = errno_to_tftp_error(errno);
            tftp_send_error(tid_sockfd, client_addr, client_len, ec, tftp_error_string(ec));
            server_log(config, 0, "[TID %u] RRQ '%s' fopen failed: %s\n",
                       bound_tid_port, filename, strerror(errno));
            return;
        }

        server_log(config, 0, "[TID %u] RRQ '%s' (%s) -> %s:%u\n",
                   bound_tid_port, filename, tftp_mode_to_string(mode),
                   client_ip, client_port);

        int rc = tftp_send_file(tid_sockfd, client_addr, client_len,
                                fp, mode, &opts, &res);
        fclose(fp);

        if (rc == 0) {
            server_log(config, 0,
                       "[TID %u] RRQ '%s' complete: %zu bytes in %zu block(s) (%d retries)\n",
                       bound_tid_port, filename, res.total_bytes,
                       res.total_blocks, res.retransmissions);
        } else {
            server_log(config, 0, "[TID %u] RRQ '%s' failed: %s\n",
                       bound_tid_port, filename, res.error_msg);
        }
        return;
    }

    if (op == TFTP_OP_WRQ) {
        int open_flags = O_WRONLY | O_CREAT | (config->allow_overwrite ? O_TRUNC : O_EXCL);
        int fd = open(full_path, open_flags, 0644);
        if (fd < 0) {
            tftp_error_code_t ec = errno_to_tftp_error(errno);
            tftp_send_error(tid_sockfd, client_addr, client_len, ec, tftp_error_string(ec));
            server_log(config, 0, "[TID %u] WRQ '%s' rejected: %s\n",
                       bound_tid_port, filename, tftp_error_string(ec));
            return;
        }

        FILE *fp = fdopen(fd, "wb");
        if (!fp) {
            close(fd);
            unlink(full_path);
            tftp_send_error(tid_sockfd, client_addr, client_len,
                            TFTP_ERR_NOT_DEFINED, "Internal server error");
            return;
        }

        server_log(config, 0, "[TID %u] WRQ '%s' (%s) <- %s:%u\n",
                   bound_tid_port, filename, tftp_mode_to_string(mode),
                   client_ip, client_port);

        uint8_t ack0[TFTP_HEADER_SIZE];
        tftp_pack_ack(ack0, sizeof(ack0), 0);

        struct sockaddr_in peer = *client_addr;
        int rc = tftp_receive_file(tid_sockfd, &peer, client_len,
                                   fp, full_path, mode, 0,
                                   ack0, sizeof(ack0), &opts, &res);
        fclose(fp);

        if (rc == 0) {
            server_log(config, 0,
                       "[TID %u] WRQ '%s' complete: %zu bytes in %zu block(s) (%d retries)\n",
                       bound_tid_port, filename, res.total_bytes,
                       res.total_blocks, res.retransmissions);
        } else {
            unlink(full_path); /* Remove incomplete uploaded file */
            server_log(config, 0, "[TID %u] WRQ '%s' failed: %s\n",
                       bound_tid_port, filename, res.error_msg);
        }
    }
}

int main(int argc, char *argv[])
{
    tftp_server_config_t config;
    tftp_server_default_config(&config);

    static const struct option long_opts[] = {
        {"port",      required_argument, NULL, 'p'},
        {"dir",       required_argument, NULL, 'd'},
        {"tid-start", required_argument, NULL, 't'},
        {"timeout",   required_argument, NULL, 'T'},
        {"retries",   required_argument, NULL, 'r'},
        {"overwrite", no_argument,       NULL, 'o'},
        {"verbose",   no_argument,       NULL, 'v'},
        {"quiet",     no_argument,       NULL, 'q'},
        {"help",      no_argument,       NULL, 'h'},
        {NULL,        0,                 NULL, 0}
    };

    int opt;
    while ((opt = getopt_long(argc, argv, "p:d:t:T:r:ovqh", long_opts, NULL)) != -1) {
        switch (opt) {
        case 'p': {
            long val = strtol(optarg, NULL, 10);
            if (val <= 0 || val > 65535) {
                fprintf(stderr, "ERROR: Invalid port '%s'\n", optarg);
                return EXIT_FAILURE;
            }
            config.port = (uint16_t)val;
            break;
        }
        case 'd':
            snprintf(config.root_dir, sizeof(config.root_dir), "%s", optarg);
            break;
        case 't': {
            long val = strtol(optarg, NULL, 10);
            if (val < 1024 || val > TFTP_TID_PORT_MAX) {
                fprintf(stderr, "ERROR: Invalid TID start port '%s'\n", optarg);
                return EXIT_FAILURE;
            }
            config.tid_port_start = (uint16_t)val;
            break;
        }
        case 'T': {
            long val = strtol(optarg, NULL, 10);
            if (val <= 0 || val > 60000) {
                fprintf(stderr, "ERROR: Invalid timeout '%s'\n", optarg);
                return EXIT_FAILURE;
            }
            config.timeout_ms = (int)val;
            break;
        }
        case 'r': {
            long val = strtol(optarg, NULL, 10);
            if (val < 0 || val > 50) {
                fprintf(stderr, "ERROR: Invalid retries '%s'\n", optarg);
                return EXIT_FAILURE;
            }
            config.max_retries = (int)val;
            break;
        }
        case 'o':
            config.allow_overwrite = 1;
            break;
        case 'v':
            config.verbose = 1;
            break;
        case 'q':
            config.quiet = 1;
            break;
        case 'h':
            print_usage(argv[0]);
            return EXIT_SUCCESS;
        default:
            print_usage(argv[0]);
            return EXIT_FAILURE;
        }
    }

    /* Validate root directory exists and is accessible */
    struct stat root_st;
    if (stat(config.root_dir, &root_st) != 0 || !S_ISDIR(root_st.st_mode)) {
        fprintf(stderr, "ERROR: Root directory '%s' does not exist or is not a directory\n",
                config.root_dir);
        return EXIT_FAILURE;
    }

    /* Install signal handlers for zombie reaping and clean shutdown */
    struct sigaction sa_chld;
    memset(&sa_chld, 0, sizeof(sa_chld));
    sa_chld.sa_handler = handle_sigchld;
    sigemptyset(&sa_chld.sa_mask);
    sa_chld.sa_flags = SA_RESTART | SA_NOCLDSTOP;
    sigaction(SIGCHLD, &sa_chld, NULL);

    struct sigaction sa_term;
    memset(&sa_term, 0, sizeof(sa_term));
    sa_term.sa_handler = handle_sigterm;
    sigemptyset(&sa_term.sa_mask);
    sa_term.sa_flags = 0;
    sigaction(SIGINT, &sa_term, NULL);
    sigaction(SIGTERM, &sa_term, NULL);

    int main_sockfd = socket(AF_INET, SOCK_DGRAM, 0);
    if (main_sockfd < 0) {
        perror("socket");
        return EXIT_FAILURE;
    }

    int reuse = 1;
    setsockopt(main_sockfd, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));

    struct sockaddr_in server_addr;
    memset(&server_addr, 0, sizeof(server_addr));
    server_addr.sin_family = AF_INET;
    server_addr.sin_addr.s_addr = htonl(INADDR_ANY);
    server_addr.sin_port = htons(config.port);

    if (bind(main_sockfd, (struct sockaddr *)&server_addr, sizeof(server_addr)) < 0) {
        perror("bind");
        close(main_sockfd);
        return EXIT_FAILURE;
    }

    char resolved_root[PATH_MAX];
    const char *display_root = realpath(config.root_dir, resolved_root)
                                   ? resolved_root
                                   : config.root_dir;

    server_log(&config, 0,
               "TFTP Server listening on 0.0.0.0:%u (root: %s, TID start: %u, overwrite: %s)\n",
               config.port, display_root, config.tid_port_start,
               config.allow_overwrite ? "enabled" : "disabled");

    uint16_t next_tid_port = config.tid_port_start;

    while (g_running) {
        uint8_t req_buf[TFTP_MAX_PACKET_SIZE];
        struct sockaddr_in client_addr;
        socklen_t client_len = sizeof(client_addr);

        ssize_t n = recvfrom(main_sockfd, req_buf, sizeof(req_buf), 0,
                             (struct sockaddr *)&client_addr, &client_len);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            perror("recvfrom");
            continue;
        }

        if (n < 2) {
            tftp_send_error(main_sockfd, &client_addr, client_len,
                            TFTP_ERR_ILLEGAL_OP, "Packet too short");
            continue;
        }

        uint16_t op = tftp_read_u16(req_buf);
        if (op != TFTP_OP_RRQ && op != TFTP_OP_WRQ) {
            tftp_send_error(main_sockfd, &client_addr, client_len,
                            TFTP_ERR_ILLEGAL_OP, "Expected RRQ or WRQ on initial port");
            continue;
        }

        uint16_t assigned_tid = next_tid_port;
        next_tid_port++;
        if (next_tid_port > TFTP_TID_PORT_MAX || next_tid_port < config.tid_port_start) {
            next_tid_port = config.tid_port_start;
        }

        pid_t pid = fork();
        if (pid < 0) {
            perror("fork");
            tftp_send_error(main_sockfd, &client_addr, client_len,
                            TFTP_ERR_NOT_DEFINED, "Server busy: fork failed");
            continue;
        }

        if (pid == 0) {
            /* Child worker process handles this transfer on its own TID port */
            close(main_sockfd);
            signal(SIGINT, SIG_DFL);
            signal(SIGTERM, SIG_DFL);
            signal(SIGCHLD, SIG_DFL);

            uint16_t bound_port = 0;
            int tid_sockfd = tftp_server_bind_tid_socket(assigned_tid, &bound_port);
            if (tid_sockfd < 0) {
                _exit(EXIT_FAILURE);
            }

            tftp_server_handle_request(tid_sockfd, bound_port,
                                       &client_addr, client_len,
                                       req_buf, (size_t)n, &config);
            close(tid_sockfd);
            fflush(stdout);
            fflush(stderr);
            _exit(EXIT_SUCCESS);
        }

        server_log(&config, 1, "Spawned worker PID %d (preferred TID %u)\n",
                   (int)pid, assigned_tid);
    }

    server_log(&config, 0, "\nShutting down TFTP Server...\n");
    close(main_sockfd);

    /* Wait briefly for active child transfers to finish */
    while (waitpid(-1, NULL, 0) > 0) {
    }

    return EXIT_SUCCESS;
}
