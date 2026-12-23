/*
 * Project: Trivial File Transfer Protocol (TFTP - RFC 1350)
 * Author: antonyjose681
 * File: include/tftp_client.h
 * Description: Client session state and function prototypes for the
 *              interactive TFTP command-line client.
 */

#ifndef TFTP_CLIENT_H
#define TFTP_CLIENT_H

#include "tftp.h"

#include <netinet/in.h>
#include <stdint.h>

typedef struct {
    int connected;
    struct sockaddr_in server_addr;
    char server_ip[INET_ADDRSTRLEN];
    uint16_t server_port;
    tftp_mode_t mode;
    int timeout_ms;
    int max_retries;
} tftp_client_t;

void tftp_client_init(tftp_client_t *client);
int tftp_client_connect(tftp_client_t *client, const char *ip, uint16_t port);
void tftp_client_disconnect(tftp_client_t *client);
int tftp_client_set_mode(tftp_client_t *client, const char *mode_str);
int tftp_client_get(tftp_client_t *client, const char *remote_file, const char *local_file);
int tftp_client_put(tftp_client_t *client, const char *local_file, const char *remote_file);
void tftp_client_print_help(void);
void tftp_client_print_status(const tftp_client_t *client);
int tftp_client_process_command(tftp_client_t *client, const char *line);

#endif /* TFTP_CLIENT_H */
