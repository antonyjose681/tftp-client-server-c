/*
 * Project: Trivial File Transfer Protocol (TFTP - RFC 1350)
 * Author: antonyjose681
 * File: include/tftp.h
 * Description: Core TFTP protocol definitions, RFC 1350 opcodes and error
 *              codes, wire-format packet serialization/parsing helpers,
 *              netascii/octet stream codecs, and stop-and-wait file transfer
 *              routines shared by both server and client.
 */

#ifndef TFTP_H
#define TFTP_H

#include <netinet/in.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/socket.h>
#include <sys/types.h>

/* Protocol defaults and limits */
#define TFTP_DEFAULT_PORT        6969
#define TFTP_TID_PORT_START      20000
#define TFTP_TID_PORT_MAX        60000
#define TFTP_DATA_SIZE           512
#define TFTP_HEADER_SIZE         4
#define TFTP_MAX_PACKET_SIZE     (TFTP_HEADER_SIZE + TFTP_DATA_SIZE)
#define TFTP_MAX_FILENAME        255
#define TFTP_MAX_MODE            16
#define TFTP_MAX_ERRMSG          512
#define TFTP_DEFAULT_TIMEOUT_SEC 5
#define TFTP_DEFAULT_MAX_RETRIES 5

/* RFC 1350 Section 5: Operation Codes */
typedef enum {
    TFTP_OP_RRQ   = 1, /* Read Request */
    TFTP_OP_WRQ   = 2, /* Write Request */
    TFTP_OP_DATA  = 3, /* Data Packet */
    TFTP_OP_ACK   = 4, /* Acknowledgment */
    TFTP_OP_ERROR = 5  /* Error Packet */
} tftp_opcode_t;

/* RFC 1350 Appendix I: Error Codes */
typedef enum {
    TFTP_ERR_NOT_DEFINED      = 0,
    TFTP_ERR_FILE_NOT_FOUND   = 1,
    TFTP_ERR_ACCESS_VIOLATION = 2,
    TFTP_ERR_DISK_FULL        = 3,
    TFTP_ERR_ILLEGAL_OP       = 4,
    TFTP_ERR_UNKNOWN_TID      = 5,
    TFTP_ERR_FILE_EXISTS      = 6,
    TFTP_ERR_NO_SUCH_USER     = 7
} tftp_error_code_t;

/* RFC 1350 Section 1: Transfer Modes */
typedef enum {
    TFTP_MODE_INVALID  = 0,
    TFTP_MODE_NETASCII = 1,
    TFTP_MODE_OCTET    = 2,
    TFTP_MODE_MAIL     = 3 /* Obsolete per RFC 1350 */
} tftp_mode_t;

/* Transfer options controlling timeouts, retries, and progress reporting */
typedef void (*tftp_progress_cb_t)(uint16_t block, size_t total_bytes, void *user_data);

typedef struct {
    int timeout_ms;
    int max_retries;
    tftp_progress_cb_t progress_cb;
    void *progress_ctx;
} tftp_transfer_opts_t;

/* Outcome summary populated by send/receive transfer functions */
typedef struct {
    size_t total_bytes;
    size_t total_blocks;
    int retransmissions;
    tftp_error_code_t error_code;
    char error_msg[TFTP_MAX_ERRMSG];
} tftp_transfer_result_t;

/* Stateful file reader supporting octet and RFC 1350 netascii encoding */
typedef struct {
    FILE *fp;
    tftp_mode_t mode;
    int pending_char;
    int eof;
} tftp_reader_t;

/* Stateful file writer supporting octet and RFC 1350 netascii decoding */
typedef struct {
    FILE *fp;
    tftp_mode_t mode;
    int saw_cr;
} tftp_writer_t;

/* Endianness helpers (unaligned-safe big-endian network byte order) */
uint16_t tftp_read_u16(const uint8_t *buf);
void tftp_write_u16(uint8_t *buf, uint16_t val);

/* Mode and error helpers */
tftp_mode_t tftp_parse_mode(const char *mode_str);
const char *tftp_mode_to_string(tftp_mode_t mode);
const char *tftp_error_string(tftp_error_code_t code);

/* Address and path utilities */
int tftp_validate_ip(const char *ip);
int tftp_addr_equal(const struct sockaddr_in *a, const struct sockaddr_in *b);
int tftp_sanitize_path(const char *root_dir, const char *filename,
                       char *resolved_out, size_t out_size);

/* Wire-format packet serialization and parsing */
ssize_t tftp_pack_request(uint8_t *buf, size_t buf_size, tftp_opcode_t op,
                          const char *filename, const char *mode);
int tftp_parse_request(const uint8_t *buf, size_t len, tftp_opcode_t *op_out,
                       char *filename_out, size_t filename_size,
                       char *mode_out, size_t mode_size);
ssize_t tftp_pack_data(uint8_t *buf, size_t buf_size, uint16_t block,
                       const uint8_t *data, size_t data_len);
ssize_t tftp_pack_ack(uint8_t *buf, size_t buf_size, uint16_t block);
ssize_t tftp_pack_error(uint8_t *buf, size_t buf_size, tftp_error_code_t code,
                        const char *msg);
int tftp_parse_error(const uint8_t *buf, size_t len, tftp_error_code_t *code_out,
                     char *msg_out, size_t msg_size);

/* Network I/O helpers */
int tftp_send_error(int sockfd, const struct sockaddr_in *peer, socklen_t peer_len,
                    tftp_error_code_t code, const char *msg);
ssize_t tftp_recvfrom_timeout(int sockfd, uint8_t *buf, size_t buf_size,
                              struct sockaddr_in *from, socklen_t *from_len,
                              int timeout_ms);

/* Netascii / Octet stream codecs */
void tftp_reader_init(tftp_reader_t *reader, FILE *fp, tftp_mode_t mode);
ssize_t tftp_reader_read(tftp_reader_t *reader, uint8_t *out, size_t max_len);
void tftp_writer_init(tftp_writer_t *writer, FILE *fp, tftp_mode_t mode);
int tftp_writer_write(tftp_writer_t *writer, const uint8_t *in, size_t len);
int tftp_writer_flush(tftp_writer_t *writer);

/* Default transfer options initializer */
void tftp_default_opts(tftp_transfer_opts_t *opts);

/*
 * Stop-and-wait file sender (used by server RRQ and client PUT).
 * Sends DATA blocks starting at 1 and awaits matching ACKs from peer_addr.
 * Returns 0 on success, -1 on failure (details stored in result).
 */
int tftp_send_file(int sockfd, const struct sockaddr_in *peer_addr, socklen_t peer_len,
                   FILE *fp, tftp_mode_t mode, const tftp_transfer_opts_t *opts,
                   tftp_transfer_result_t *result);

/*
 * Stop-and-wait file receiver (used by server WRQ and client GET).
 *
 * If lock_peer_on_first_data is non-zero (client GET):
 *   - initial_pkt/initial_pkt_len holds the RRQ packet to retransmit on timeout
 *     before block 1 arrives.
 *   - peer_addr initially holds the server's main address; once DATA block 1
 *     arrives from the server child's new TID port (same IP), peer_addr is
 *     locked to that TID for the remainder of the transfer.
 *   - The local file at output_path is opened lazily ONLY after DATA block 1
 *     arrives, preventing empty files on server ERROR responses.
 *
 * If lock_peer_on_first_data is zero (server WRQ):
 *   - peer_addr is already fixed to the client's TID.
 *   - initial_pkt/initial_pkt_len holds ACK(0) to send/retransmit before DATA 1.
 *   - fp_existing (if non-NULL) is used directly; otherwise output_path is opened.
 *
 * Returns 0 on success, -1 on failure (details stored in result).
 */
int tftp_receive_file(int sockfd, struct sockaddr_in *peer_addr, socklen_t peer_len,
                      FILE *fp_existing, const char *output_path, tftp_mode_t mode,
                      int lock_peer_on_first_data,
                      const uint8_t *initial_pkt, size_t initial_pkt_len,
                      const tftp_transfer_opts_t *opts,
                      tftp_transfer_result_t *result);

#endif /* TFTP_H */
