/*
 * Project: Trivial File Transfer Protocol (TFTP - RFC 1350)
 * Author: antonyjose681
 * File: src/tftp.c
 * Description: Implementation of RFC 1350 wire serialization, error handling,
 *              netascii/octet codecs, path sandboxing, poll-based UDP timeouts,
 *              and stop-and-wait file transfer routines.
 */

#define _POSIX_C_SOURCE 200809L

#include "tftp.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <poll.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>
#include <unistd.h>

#ifndef PATH_MAX
#define PATH_MAX 4096
#endif

static uint64_t monotonic_ms(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0;
    }
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

static void set_result_error(tftp_transfer_result_t *result,
                             tftp_error_code_t code, const char *msg)
{
    if (!result) {
        return;
    }
    result->error_code = code;
    if (msg && msg[0] != '\0') {
        snprintf(result->error_msg, sizeof(result->error_msg), "%s", msg);
    } else {
        snprintf(result->error_msg, sizeof(result->error_msg), "%s",
                 tftp_error_string(code));
    }
}

uint16_t tftp_read_u16(const uint8_t *buf)
{
    return (uint16_t)(((uint16_t)buf[0] << 8) | (uint16_t)buf[1]);
}

void tftp_write_u16(uint8_t *buf, uint16_t val)
{
    buf[0] = (uint8_t)((val >> 8) & 0xFFU);
    buf[1] = (uint8_t)(val & 0xFFU);
}

tftp_mode_t tftp_parse_mode(const char *mode_str)
{
    if (!mode_str) {
        return TFTP_MODE_INVALID;
    }
    if (strcasecmp(mode_str, "netascii") == 0) {
        return TFTP_MODE_NETASCII;
    }
    if (strcasecmp(mode_str, "octet") == 0) {
        return TFTP_MODE_OCTET;
    }
    if (strcasecmp(mode_str, "mail") == 0) {
        return TFTP_MODE_MAIL;
    }
    return TFTP_MODE_INVALID;
}

const char *tftp_mode_to_string(tftp_mode_t mode)
{
    switch (mode) {
    case TFTP_MODE_NETASCII:
        return "netascii";
    case TFTP_MODE_OCTET:
        return "octet";
    case TFTP_MODE_MAIL:
        return "mail";
    default:
        return "invalid";
    }
}

const char *tftp_error_string(tftp_error_code_t code)
{
    switch (code) {
    case TFTP_ERR_NOT_DEFINED:
        return "Not defined";
    case TFTP_ERR_FILE_NOT_FOUND:
        return "File not found";
    case TFTP_ERR_ACCESS_VIOLATION:
        return "Access violation";
    case TFTP_ERR_DISK_FULL:
        return "Disk full or allocation exceeded";
    case TFTP_ERR_ILLEGAL_OP:
        return "Illegal TFTP operation";
    case TFTP_ERR_UNKNOWN_TID:
        return "Unknown transfer ID";
    case TFTP_ERR_FILE_EXISTS:
        return "File already exists";
    case TFTP_ERR_NO_SUCH_USER:
        return "No such user";
    default:
        return "Unknown error";
    }
}

int tftp_validate_ip(const char *ip)
{
    struct in_addr addr;
    if (!ip || ip[0] == '\0') {
        return 0;
    }
    return inet_pton(AF_INET, ip, &addr) == 1;
}

int tftp_addr_equal(const struct sockaddr_in *a, const struct sockaddr_in *b)
{
    if (!a || !b) {
        return 0;
    }
    return a->sin_family == b->sin_family &&
           a->sin_port == b->sin_port &&
           a->sin_addr.s_addr == b->sin_addr.s_addr;
}

int tftp_sanitize_path(const char *root_dir, const char *filename,
                       char *resolved_out, size_t out_size)
{
    char root_real[PATH_MAX];
    char candidate[PATH_MAX];
    char parent_dir[PATH_MAX];
    char parent_real[PATH_MAX];
    const char *base_name;
    size_t root_len;
    size_t i;

    if (!root_dir || !filename || !resolved_out || out_size == 0) {
        return -1;
    }
    if (filename[0] == '\0' || filename[0] == '/' || filename[0] == '\\') {
        return -1;
    }

    /* Reject backslashes, control characters, and any '..' path segment */
    for (i = 0; filename[i] != '\0'; i++) {
        unsigned char ch = (unsigned char)filename[i];
        if (ch == '\\' || ch < 0x20 || ch == 0x7F) {
            return -1;
        }
        if (filename[i] == '.' && filename[i + 1] == '.') {
            int at_start = (i == 0 || filename[i - 1] == '/');
            int at_end = (filename[i + 2] == '\0' || filename[i + 2] == '/');
            if (at_start && at_end) {
                return -1;
            }
        }
    }

    /* Reject trailing slash (directory rather than file) */
    if (filename[strlen(filename) - 1] == '/') {
        return -1;
    }

    if (!realpath(root_dir, root_real)) {
        return -1;
    }

    if (snprintf(candidate, sizeof(candidate), "%s/%s", root_real, filename) >= (int)sizeof(candidate)) {
        return -1;
    }

    /*
     * Resolve the parent directory with realpath() so symlinks cannot escape
     * root_dir, while still allowing non-existent target files for WRQ.
     */
    const char *last_slash = strrchr(candidate, '/');
    if (!last_slash) {
        return -1;
    }
    size_t parent_len = (size_t)(last_slash - candidate);
    if (parent_len == 0) {
        parent_dir[0] = '/';
        parent_dir[1] = '\0';
    } else if (parent_len >= sizeof(parent_dir)) {
        return -1;
    } else {
        memcpy(parent_dir, candidate, parent_len);
        parent_dir[parent_len] = '\0';
    }

    base_name = last_slash + 1;
    if (base_name[0] == '\0' || strcmp(base_name, ".") == 0 || strcmp(base_name, "..") == 0) {
        return -1;
    }

    if (!realpath(parent_dir, parent_real)) {
        return -1;
    }

    root_len = strlen(root_real);
    if (strcmp(root_real, "/") != 0) {
        if (strncmp(parent_real, root_real, root_len) != 0 ||
            (parent_real[root_len] != '\0' && parent_real[root_len] != '/')) {
            return -1;
        }
    }

    /* If the target itself already exists (e.g. RRQ or symlink), verify it too */
    char target_full[PATH_MAX];
    if (snprintf(target_full, sizeof(target_full), "%s/%s", parent_real, base_name) >= (int)sizeof(target_full)) {
        return -1;
    }

    char target_real[PATH_MAX];
    if (realpath(target_full, target_real) != NULL) {
        if (strcmp(root_real, "/") != 0) {
            if (strncmp(target_real, root_real, root_len) != 0 ||
                (target_real[root_len] != '\0' && target_real[root_len] != '/')) {
                return -1;
            }
        }
        if (snprintf(resolved_out, out_size, "%s", target_real) >= (int)out_size) {
            return -1;
        }
    } else {
        if (snprintf(resolved_out, out_size, "%s", target_full) >= (int)out_size) {
            return -1;
        }
    }

    return 0;
}

ssize_t tftp_pack_request(uint8_t *buf, size_t buf_size, tftp_opcode_t op,
                          const char *filename, const char *mode)
{
    size_t fname_len;
    size_t mode_len;
    size_t total_len;

    if (!buf || !filename || !mode) {
        return -1;
    }
    if (op != TFTP_OP_RRQ && op != TFTP_OP_WRQ) {
        return -1;
    }

    fname_len = strlen(filename);
    mode_len = strlen(mode);
    if (fname_len == 0 || fname_len > TFTP_MAX_FILENAME ||
        mode_len == 0 || mode_len >= TFTP_MAX_MODE) {
        return -1;
    }

    total_len = 2 + fname_len + 1 + mode_len + 1;
    if (total_len > buf_size) {
        return -1;
    }

    tftp_write_u16(buf, (uint16_t)op);
    memcpy(buf + 2, filename, fname_len + 1);
    memcpy(buf + 2 + fname_len + 1, mode, mode_len + 1);

    return (ssize_t)total_len;
}

int tftp_parse_request(const uint8_t *buf, size_t len, tftp_opcode_t *op_out,
                       char *filename_out, size_t filename_size,
                       char *mode_out, size_t mode_size)
{
    uint16_t op;
    const uint8_t *fname_start;
    const uint8_t *fname_end;
    const uint8_t *mode_start;
    const uint8_t *mode_end;
    size_t fname_len;
    size_t mode_len;

    if (!buf || len < 4 || !op_out || !filename_out || !mode_out ||
        filename_size == 0 || mode_size == 0) {
        return -1;
    }

    op = tftp_read_u16(buf);
    if (op != TFTP_OP_RRQ && op != TFTP_OP_WRQ) {
        return -1;
    }

    fname_start = buf + 2;
    fname_end = memchr(fname_start, '\0', len - 2);
    if (!fname_end) {
        return -1;
    }
    fname_len = (size_t)(fname_end - fname_start);
    if (fname_len == 0 || fname_len >= filename_size) {
        return -1;
    }

    mode_start = fname_end + 1;
    if ((size_t)(mode_start - buf) >= len) {
        return -1;
    }
    mode_end = memchr(mode_start, '\0', len - (size_t)(mode_start - buf));
    if (!mode_end) {
        return -1;
    }
    mode_len = (size_t)(mode_end - mode_start);
    if (mode_len == 0 || mode_len >= mode_size) {
        return -1;
    }

    *op_out = (tftp_opcode_t)op;
    memcpy(filename_out, fname_start, fname_len);
    filename_out[fname_len] = '\0';
    memcpy(mode_out, mode_start, mode_len);
    mode_out[mode_len] = '\0';

    return 0;
}

ssize_t tftp_pack_data(uint8_t *buf, size_t buf_size, uint16_t block,
                       const uint8_t *data, size_t data_len)
{
    if (!buf || data_len > TFTP_DATA_SIZE || buf_size < TFTP_HEADER_SIZE + data_len) {
        return -1;
    }
    if (data_len > 0 && !data) {
        return -1;
    }

    tftp_write_u16(buf, (uint16_t)TFTP_OP_DATA);
    tftp_write_u16(buf + 2, block);
    if (data_len > 0) {
        memcpy(buf + TFTP_HEADER_SIZE, data, data_len);
    }
    return (ssize_t)(TFTP_HEADER_SIZE + data_len);
}

ssize_t tftp_pack_ack(uint8_t *buf, size_t buf_size, uint16_t block)
{
    if (!buf || buf_size < TFTP_HEADER_SIZE) {
        return -1;
    }
    tftp_write_u16(buf, (uint16_t)TFTP_OP_ACK);
    tftp_write_u16(buf + 2, block);
    return TFTP_HEADER_SIZE;
}

ssize_t tftp_pack_error(uint8_t *buf, size_t buf_size, tftp_error_code_t code,
                        const char *msg)
{
    const char *text = (msg && msg[0] != '\0') ? msg : tftp_error_string(code);
    size_t msg_len = strlen(text);
    size_t max_msg_len;

    if (!buf || buf_size < TFTP_HEADER_SIZE + 1) {
        return -1;
    }

    max_msg_len = buf_size - TFTP_HEADER_SIZE - 1;
    if (msg_len > max_msg_len) {
        msg_len = max_msg_len;
    }

    tftp_write_u16(buf, (uint16_t)TFTP_OP_ERROR);
    tftp_write_u16(buf + 2, (uint16_t)code);
    memcpy(buf + TFTP_HEADER_SIZE, text, msg_len);
    buf[TFTP_HEADER_SIZE + msg_len] = '\0';

    return (ssize_t)(TFTP_HEADER_SIZE + msg_len + 1);
}

int tftp_parse_error(const uint8_t *buf, size_t len, tftp_error_code_t *code_out,
                     char *msg_out, size_t msg_size)
{
    size_t msg_len;

    if (!buf || len < TFTP_HEADER_SIZE) {
        return -1;
    }
    if (tftp_read_u16(buf) != TFTP_OP_ERROR) {
        return -1;
    }

    if (code_out) {
        *code_out = (tftp_error_code_t)tftp_read_u16(buf + 2);
    }

    if (msg_out && msg_size > 0) {
        const uint8_t *msg_start = buf + TFTP_HEADER_SIZE;
        size_t avail = len - TFTP_HEADER_SIZE;
        const uint8_t *nul = memchr(msg_start, '\0', avail);
        msg_len = nul ? (size_t)(nul - msg_start) : avail;
        if (msg_len >= msg_size) {
            msg_len = msg_size - 1;
        }
        memcpy(msg_out, msg_start, msg_len);
        msg_out[msg_len] = '\0';
    }

    return 0;
}

int tftp_send_error(int sockfd, const struct sockaddr_in *peer, socklen_t peer_len,
                    tftp_error_code_t code, const char *msg)
{
    uint8_t buf[TFTP_MAX_PACKET_SIZE];
    ssize_t len = tftp_pack_error(buf, sizeof(buf), code, msg);
    if (len < 0) {
        return -1;
    }
    ssize_t sent = sendto(sockfd, buf, (size_t)len, 0,
                          (const struct sockaddr *)peer, peer_len);
    return (sent == len) ? 0 : -1;
}

ssize_t tftp_recvfrom_timeout(int sockfd, uint8_t *buf, size_t buf_size,
                              struct sockaddr_in *from, socklen_t *from_len,
                              int timeout_ms)
{
    struct pollfd pfd;
    int rc;

    pfd.fd = sockfd;
    pfd.events = POLLIN;
    pfd.revents = 0;

    for (;;) {
        rc = poll(&pfd, 1, timeout_ms);
        if (rc < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        if (rc == 0) {
            errno = ETIMEDOUT;
            return -1;
        }
        if (pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) {
            errno = EIO;
            return -1;
        }
        if (pfd.revents & POLLIN) {
            ssize_t n = recvfrom(sockfd, buf, buf_size, 0,
                                 (struct sockaddr *)from, from_len);
            if (n < 0 && errno == EINTR) {
                continue;
            }
            return n;
        }
    }
}

void tftp_reader_init(tftp_reader_t *reader, FILE *fp, tftp_mode_t mode)
{
    reader->fp = fp;
    reader->mode = mode;
    reader->pending_char = -1;
    reader->eof = 0;
}

ssize_t tftp_reader_read(tftp_reader_t *reader, uint8_t *out, size_t max_len)
{
    if (!reader || !reader->fp || !out) {
        return -1;
    }

    if (reader->mode == TFTP_MODE_OCTET) {
        size_t n = fread(out, 1, max_len, reader->fp);
        if (ferror(reader->fp)) {
            return -1;
        }
        if (n < max_len) {
            reader->eof = 1;
        }
        return (ssize_t)n;
    }

    if (reader->mode == TFTP_MODE_NETASCII) {
        size_t count = 0;
        while (count < max_len) {
            if (reader->pending_char != -1) {
                out[count++] = (uint8_t)reader->pending_char;
                reader->pending_char = -1;
                continue;
            }
            if (reader->eof) {
                break;
            }
            int c = fgetc(reader->fp);
            if (c == EOF) {
                if (ferror(reader->fp)) {
                    return -1;
                }
                reader->eof = 1;
                break;
            }
            if (c == '\n') {
                out[count++] = '\r';
                reader->pending_char = '\n';
            } else if (c == '\r') {
                out[count++] = '\r';
                reader->pending_char = '\0';
            } else {
                out[count++] = (uint8_t)c;
            }
        }
        return (ssize_t)count;
    }

    return -1;
}

void tftp_writer_init(tftp_writer_t *writer, FILE *fp, tftp_mode_t mode)
{
    writer->fp = fp;
    writer->mode = mode;
    writer->saw_cr = 0;
}

int tftp_writer_write(tftp_writer_t *writer, const uint8_t *in, size_t len)
{
    if (!writer || !writer->fp || (len > 0 && !in)) {
        return -1;
    }
    if (len == 0) {
        return 0;
    }

    if (writer->mode == TFTP_MODE_OCTET) {
        return (fwrite(in, 1, len, writer->fp) == len) ? 0 : -1;
    }

    if (writer->mode == TFTP_MODE_NETASCII) {
        for (size_t i = 0; i < len; i++) {
            uint8_t b = in[i];
            if (writer->saw_cr) {
                writer->saw_cr = 0;
                if (b == '\n') {
                    if (fputc('\n', writer->fp) == EOF) {
                        return -1;
                    }
                } else if (b == '\0') {
                    if (fputc('\r', writer->fp) == EOF) {
                        return -1;
                    }
                } else if (b == '\r') {
                    if (fputc('\r', writer->fp) == EOF) {
                        return -1;
                    }
                    writer->saw_cr = 1;
                } else {
                    if (fputc('\r', writer->fp) == EOF || fputc(b, writer->fp) == EOF) {
                        return -1;
                    }
                }
            } else {
                if (b == '\r') {
                    writer->saw_cr = 1;
                } else {
                    if (fputc(b, writer->fp) == EOF) {
                        return -1;
                    }
                }
            }
        }
        return ferror(writer->fp) ? -1 : 0;
    }

    return -1;
}

int tftp_writer_flush(tftp_writer_t *writer)
{
    if (!writer || !writer->fp) {
        return -1;
    }
    if (writer->mode == TFTP_MODE_NETASCII && writer->saw_cr) {
        writer->saw_cr = 0;
        if (fputc('\r', writer->fp) == EOF) {
            return -1;
        }
    }
    if (fflush(writer->fp) != 0 || ferror(writer->fp)) {
        return -1;
    }
    return 0;
}

void tftp_default_opts(tftp_transfer_opts_t *opts)
{
    if (!opts) {
        return;
    }
    opts->timeout_ms = TFTP_DEFAULT_TIMEOUT_SEC * 1000;
    opts->max_retries = TFTP_DEFAULT_MAX_RETRIES;
    opts->progress_cb = NULL;
    opts->progress_ctx = NULL;
}

int tftp_send_file(int sockfd, const struct sockaddr_in *peer_addr, socklen_t peer_len,
                   FILE *fp, tftp_mode_t mode, const tftp_transfer_opts_t *opts,
                   tftp_transfer_result_t *result)
{
    tftp_transfer_opts_t cfg;
    tftp_reader_t reader;
    uint8_t data_buf[TFTP_DATA_SIZE];
    uint8_t tx_pkt[TFTP_MAX_PACKET_SIZE];
    uint8_t rx_pkt[TFTP_MAX_PACKET_SIZE];
    uint16_t block = 1;

    if (result) {
        memset(result, 0, sizeof(*result));
    }
    if (!peer_addr || !fp) {
        set_result_error(result, TFTP_ERR_NOT_DEFINED, "Invalid transfer arguments");
        return -1;
    }

    if (opts) {
        cfg = *opts;
    } else {
        tftp_default_opts(&cfg);
    }

    tftp_reader_init(&reader, fp, mode);

    for (;;) {
        ssize_t n = tftp_reader_read(&reader, data_buf, TFTP_DATA_SIZE);
        if (n < 0) {
            tftp_send_error(sockfd, peer_addr, peer_len,
                            TFTP_ERR_NOT_DEFINED, "Local file read error");
            set_result_error(result, TFTP_ERR_NOT_DEFINED, "Local file read error");
            return -1;
        }

        ssize_t pkt_len = tftp_pack_data(tx_pkt, sizeof(tx_pkt), block, data_buf, (size_t)n);
        if (pkt_len < 0) {
            set_result_error(result, TFTP_ERR_NOT_DEFINED, "Failed to pack DATA packet");
            return -1;
        }

        int attempt = 0;
        int acked = 0;

        while (!acked) {
            ssize_t sent = sendto(sockfd, tx_pkt, (size_t)pkt_len, 0,
                                  (const struct sockaddr *)peer_addr, peer_len);
            if (sent != pkt_len) {
                set_result_error(result, TFTP_ERR_NOT_DEFINED, strerror(errno));
                return -1;
            }

            uint64_t deadline = monotonic_ms() + (uint64_t)cfg.timeout_ms;

            for (;;) {
                uint64_t now = monotonic_ms();
                int remaining_ms = (now < deadline) ? (int)(deadline - now) : 0;

                struct sockaddr_in from_addr;
                socklen_t from_len = sizeof(from_addr);
                ssize_t rx_len = tftp_recvfrom_timeout(sockfd, rx_pkt, sizeof(rx_pkt),
                                                       &from_addr, &from_len, remaining_ms);
                if (rx_len < 0) {
                    if (errno == ETIMEDOUT) {
                        if (attempt < cfg.max_retries) {
                            attempt++;
                            if (result) {
                                result->retransmissions++;
                            }
                            break; /* Retransmit current DATA block */
                        }
                        set_result_error(result, TFTP_ERR_NOT_DEFINED,
                                         "Transfer timed out waiting for ACK");
                        return -1;
                    }
                    set_result_error(result, TFTP_ERR_NOT_DEFINED, strerror(errno));
                    return -1;
                }

                /* RFC 1350 Section 4: Reject packets from unknown TIDs without aborting */
                if (!tftp_addr_equal(&from_addr, peer_addr)) {
                    tftp_send_error(sockfd, &from_addr, from_len,
                                    TFTP_ERR_UNKNOWN_TID, "Unknown transfer ID");
                    continue;
                }

                if (rx_len < TFTP_HEADER_SIZE) {
                    continue;
                }

                uint16_t op = tftp_read_u16(rx_pkt);
                if (op == TFTP_OP_ERROR) {
                    tftp_error_code_t err_code = TFTP_ERR_NOT_DEFINED;
                    char err_msg[TFTP_MAX_ERRMSG] = {0};
                    tftp_parse_error(rx_pkt, (size_t)rx_len, &err_code, err_msg, sizeof(err_msg));
                    set_result_error(result, err_code, err_msg);
                    return -1;
                }

                if (op == TFTP_OP_ACK) {
                    uint16_t ack_block = tftp_read_u16(rx_pkt + 2);
                    if (ack_block == block) {
                        acked = 1;
                        if (result) {
                            result->total_bytes += (size_t)n;
                            result->total_blocks++;
                        }
                        if (cfg.progress_cb) {
                            cfg.progress_cb(block, result ? result->total_bytes : (size_t)n,
                                            cfg.progress_ctx);
                        }
                        break;
                    }
                    /*
                     * RFC 1123 Section 4.2.3.1 (Sorcerer's Apprentice fix):
                     * Ignore duplicate/old ACKs instead of retransmitting immediately.
                     */
                    continue;
                }

                tftp_send_error(sockfd, peer_addr, peer_len,
                                TFTP_ERR_ILLEGAL_OP, "Illegal TFTP operation");
                set_result_error(result, TFTP_ERR_ILLEGAL_OP, "Illegal TFTP operation");
                return -1;
            }
        }

        if (n < TFTP_DATA_SIZE) {
            break; /* Final packet (< 512 bytes) acknowledged */
        }
        block++;
    }

    return 0;
}

int tftp_receive_file(int sockfd, struct sockaddr_in *peer_addr, socklen_t peer_len,
                      FILE *fp_existing, const char *output_path, tftp_mode_t mode,
                      int lock_peer_on_first_data,
                      const uint8_t *initial_pkt, size_t initial_pkt_len,
                      const tftp_transfer_opts_t *opts,
                      tftp_transfer_result_t *result)
{
    tftp_transfer_opts_t cfg;
    tftp_writer_t writer;
    FILE *fp = fp_existing;
    int owns_fp = 0;
    int peer_locked = !lock_peer_on_first_data;
    struct in_addr expected_server_ip;
    uint8_t rx_pkt[TFTP_MAX_PACKET_SIZE];
    uint8_t ack_pkt[TFTP_HEADER_SIZE];
    uint16_t expected_block = 1;
    uint16_t last_acked_block = 0;
    int has_received_block = 0;
    int retries = 0;

    if (result) {
        memset(result, 0, sizeof(*result));
    }
    if (!peer_addr || (!fp_existing && !output_path)) {
        set_result_error(result, TFTP_ERR_NOT_DEFINED, "Invalid transfer arguments");
        return -1;
    }

    expected_server_ip = peer_addr->sin_addr;

    if (opts) {
        cfg = *opts;
    } else {
        tftp_default_opts(&cfg);
    }

    if (fp) {
        tftp_writer_init(&writer, fp, mode);
    }

    /* Send initial packet (RRQ for client GET, or ACK(0) for server WRQ) */
    if (initial_pkt && initial_pkt_len > 0) {
        ssize_t sent = sendto(sockfd, initial_pkt, initial_pkt_len, 0,
                              (const struct sockaddr *)peer_addr, peer_len);
        if (sent != (ssize_t)initial_pkt_len) {
            set_result_error(result, TFTP_ERR_NOT_DEFINED, strerror(errno));
            return -1;
        }
    }

    for (;;) {
        uint64_t deadline = monotonic_ms() + (uint64_t)cfg.timeout_ms;

        for (;;) {
            uint64_t now = monotonic_ms();
            int remaining_ms = (now < deadline) ? (int)(deadline - now) : 0;

            struct sockaddr_in from_addr;
            socklen_t from_len = sizeof(from_addr);
            ssize_t rx_len = tftp_recvfrom_timeout(sockfd, rx_pkt, sizeof(rx_pkt),
                                                   &from_addr, &from_len, remaining_ms);
            if (rx_len < 0) {
                if (errno == ETIMEDOUT) {
                    if (retries < cfg.max_retries) {
                        retries++;
                        if (result) {
                            result->retransmissions++;
                        }
                        /* Retransmit last control packet (initial RRQ/ACK0 or last ACK) */
                        if (!has_received_block && initial_pkt && initial_pkt_len > 0) {
                            sendto(sockfd, initial_pkt, initial_pkt_len, 0,
                                   (const struct sockaddr *)peer_addr, peer_len);
                        } else if (has_received_block) {
                            tftp_pack_ack(ack_pkt, sizeof(ack_pkt), last_acked_block);
                            sendto(sockfd, ack_pkt, sizeof(ack_pkt), 0,
                                   (const struct sockaddr *)peer_addr, peer_len);
                        }
                        break; /* Reset deadline for next attempt */
                    }
                    set_result_error(result, TFTP_ERR_NOT_DEFINED,
                                     "Transfer timed out waiting for DATA");
                    goto fail;
                }
                set_result_error(result, TFTP_ERR_NOT_DEFINED, strerror(errno));
                goto fail;
            }

            /* Validate sender address / TID */
            if (!peer_locked) {
                if (from_addr.sin_addr.s_addr != expected_server_ip.s_addr) {
                    tftp_send_error(sockfd, &from_addr, from_len,
                                    TFTP_ERR_UNKNOWN_TID, "Unknown transfer ID");
                    continue;
                }
            } else {
                if (!tftp_addr_equal(&from_addr, peer_addr)) {
                    tftp_send_error(sockfd, &from_addr, from_len,
                                    TFTP_ERR_UNKNOWN_TID, "Unknown transfer ID");
                    continue;
                }
            }

            if (rx_len < TFTP_HEADER_SIZE) {
                continue;
            }

            uint16_t op = tftp_read_u16(rx_pkt);
            if (op == TFTP_OP_ERROR) {
                tftp_error_code_t err_code = TFTP_ERR_NOT_DEFINED;
                char err_msg[TFTP_MAX_ERRMSG] = {0};
                tftp_parse_error(rx_pkt, (size_t)rx_len, &err_code, err_msg, sizeof(err_msg));
                set_result_error(result, err_code, err_msg);
                goto fail;
            }

            if (op != TFTP_OP_DATA) {
                tftp_send_error(sockfd, &from_addr, from_len,
                                TFTP_ERR_ILLEGAL_OP, "Illegal TFTP operation");
                set_result_error(result, TFTP_ERR_ILLEGAL_OP, "Illegal TFTP operation");
                goto fail;
            }

            uint16_t rx_block = tftp_read_u16(rx_pkt + 2);
            size_t data_len = (size_t)(rx_len - TFTP_HEADER_SIZE);

            if (rx_block == expected_block) {
                /* Lock server's child TID port upon receiving DATA block 1 */
                if (!peer_locked) {
                    *peer_addr = from_addr;
                    peer_len = from_len;
                    peer_locked = 1;
                }

                /* Open output file lazily so server errors leave no empty file */
                if (!fp) {
                    fp = fopen(output_path, "wb");
                    if (!fp) {
                        tftp_error_code_t ec = (errno == EACCES) ? TFTP_ERR_ACCESS_VIOLATION
                                                                 : TFTP_ERR_NOT_DEFINED;
                        tftp_send_error(sockfd, peer_addr, peer_len, ec, strerror(errno));
                        set_result_error(result, ec, strerror(errno));
                        goto fail;
                    }
                    owns_fp = 1;
                    tftp_writer_init(&writer, fp, mode);
                }

                if (tftp_writer_write(&writer, rx_pkt + TFTP_HEADER_SIZE, data_len) != 0) {
                    tftp_send_error(sockfd, peer_addr, peer_len,
                                    TFTP_ERR_DISK_FULL, "Disk full or write error");
                    set_result_error(result, TFTP_ERR_DISK_FULL, "Disk full or write error");
                    goto fail;
                }

                if (data_len < TFTP_DATA_SIZE) {
                    if (tftp_writer_flush(&writer) != 0) {
                        tftp_send_error(sockfd, peer_addr, peer_len,
                                        TFTP_ERR_DISK_FULL, "Disk full or flush error");
                        set_result_error(result, TFTP_ERR_DISK_FULL, "Disk full or flush error");
                        goto fail;
                    }
                }

                tftp_pack_ack(ack_pkt, sizeof(ack_pkt), expected_block);
                if (sendto(sockfd, ack_pkt, sizeof(ack_pkt), 0,
                           (const struct sockaddr *)peer_addr, peer_len) != (ssize_t)sizeof(ack_pkt)) {
                    set_result_error(result, TFTP_ERR_NOT_DEFINED, strerror(errno));
                    goto fail;
                }

                if (result) {
                    result->total_bytes += data_len;
                    result->total_blocks++;
                }
                if (cfg.progress_cb) {
                    cfg.progress_cb(expected_block,
                                    result ? result->total_bytes : data_len,
                                    cfg.progress_ctx);
                }

                last_acked_block = expected_block;
                has_received_block = 1;
                expected_block++;
                retries = 0;

                if (data_len < TFTP_DATA_SIZE) {
                    if (owns_fp && fp) {
                        fclose(fp);
                    }
                    return 0;
                }
                break; /* Advance to waiting for next block */
            }

            /* Duplicate previous DATA block: previous ACK was lost -> resend ACK */
            if (has_received_block && rx_block == last_acked_block) {
                tftp_pack_ack(ack_pkt, sizeof(ack_pkt), last_acked_block);
                sendto(sockfd, ack_pkt, sizeof(ack_pkt), 0,
                       (const struct sockaddr *)peer_addr, peer_len);
                if (result) {
                    result->retransmissions++;
                }
                continue;
            }

            /* Ignore older duplicates */
        }
    }

fail:
    if (owns_fp && fp) {
        fclose(fp);
        if (output_path) {
            unlink(output_path); /* Remove incomplete downloaded file on failure */
        }
    }
    return -1;
}
