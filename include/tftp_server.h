/*
 * Project: Trivial File Transfer Protocol (TFTP - RFC 1350)
 * Author: antonyjose681
 * File: include/tftp_server.h
 * Description: Configuration structure and function prototypes for the
 *              concurrent fork-based TFTP UDP server.
 */

#ifndef TFTP_SERVER_H
#define TFTP_SERVER_H

#include "tftp.h"

#include <limits.h>
#include <stdint.h>

#ifndef PATH_MAX
#define PATH_MAX 4096
#endif

typedef struct {
    uint16_t port;
    uint16_t tid_port_start;
    char root_dir[PATH_MAX];
    int timeout_ms;
    int max_retries;
    int allow_overwrite;
    int verbose;
    int quiet;
} tftp_server_config_t;

void tftp_server_default_config(tftp_server_config_t *config);
int tftp_server_bind_tid_socket(uint16_t preferred_port, uint16_t *bound_port_out);
void tftp_server_handle_request(int tid_sockfd, uint16_t bound_tid_port,
                                const struct sockaddr_in *client_addr,
                                socklen_t client_len,
                                const uint8_t *req_buf, size_t req_len,
                                const tftp_server_config_t *config);

#endif /* TFTP_SERVER_H */
