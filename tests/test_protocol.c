/*
 * Project: Trivial File Transfer Protocol (TFTP - RFC 1350)
 * File: tests/test_protocol.c
 * Description: Unit tests for wire packet serialization/parsing, mode and IP
 *              validation, netascii/octet codecs across block boundaries, and
 *              server path sandboxing.
 */

#define _POSIX_C_SOURCE 200809L

#include "tftp.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int g_tests_passed = 0;

#define RUN_TEST(fn)                     \
    do {                                 \
        printf("  [RUN ] %s\n", #fn);    \
        fn();                            \
        g_tests_passed++;                \
        printf("  [PASS] %s\n", #fn);    \
    } while (0)

static void test_u16_codec(void)
{
    uint8_t buf[2];
    tftp_write_u16(buf, 0x1234);
    assert(buf[0] == 0x12 && buf[1] == 0x34);
    assert(tftp_read_u16(buf) == 0x1234);

    tftp_write_u16(buf, 0xFFFF);
    assert(tftp_read_u16(buf) == 0xFFFF);

    tftp_write_u16(buf, 0x0001);
    assert(buf[0] == 0x00 && buf[1] == 0x01);
    assert(tftp_read_u16(buf) == 1);
}

static void test_modes_and_ip(void)
{
    assert(tftp_parse_mode("octet") == TFTP_MODE_OCTET);
    assert(tftp_parse_mode("OCTET") == TFTP_MODE_OCTET);
    assert(tftp_parse_mode("netascii") == TFTP_MODE_NETASCII);
    assert(tftp_parse_mode("NetAscii") == TFTP_MODE_NETASCII);
    assert(tftp_parse_mode("mail") == TFTP_MODE_MAIL);
    assert(tftp_parse_mode("binary") == TFTP_MODE_INVALID);
    assert(tftp_parse_mode("") == TFTP_MODE_INVALID);
    assert(tftp_parse_mode(NULL) == TFTP_MODE_INVALID);

    assert(tftp_validate_ip("127.0.0.1") == 1);
    assert(tftp_validate_ip("192.168.1.42") == 1);
    assert(tftp_validate_ip("0.0.0.0") == 1);
    assert(tftp_validate_ip("256.0.0.1") == 0);
    assert(tftp_validate_ip("not.an.ip") == 0);
    assert(tftp_validate_ip("") == 0);
    assert(tftp_validate_ip(NULL) == 0);
}

static void test_request_pack_parse(void)
{
    uint8_t buf[TFTP_MAX_PACKET_SIZE];
    tftp_opcode_t op;
    char fname[256];
    char mode[16];

    ssize_t len = tftp_pack_request(buf, sizeof(buf), TFTP_OP_RRQ, "README", "netascii");
    assert(len == 2 + 6 + 1 + 8 + 1);
    assert(tftp_parse_request(buf, (size_t)len, &op, fname, sizeof(fname), mode, sizeof(mode)) == 0);
    assert(op == TFTP_OP_RRQ);
    assert(strcmp(fname, "README") == 0);
    assert(strcmp(mode, "netascii") == 0);

    len = tftp_pack_request(buf, sizeof(buf), TFTP_OP_WRQ, "firmware.bin", "octet");
    assert(len > 0);
    assert(tftp_parse_request(buf, (size_t)len, &op, fname, sizeof(fname), mode, sizeof(mode)) == 0);
    assert(op == TFTP_OP_WRQ);
    assert(strcmp(fname, "firmware.bin") == 0);
    assert(strcmp(mode, "octet") == 0);

    /* Reject invalid opcode */
    assert(tftp_pack_request(buf, sizeof(buf), TFTP_OP_DATA, "a", "octet") < 0);

    /* Reject malformed request missing trailing NUL */
    uint8_t bad1[] = {0x00, 0x01, 'a', 'b', '\0', 'o', 'c', 't', 'e', 't'};
    assert(tftp_parse_request(bad1, sizeof(bad1), &op, fname, sizeof(fname), mode, sizeof(mode)) < 0);

    /* Reject empty filename */
    uint8_t bad2[] = {0x00, 0x01, '\0', 'o', 'c', 't', 'e', 't', '\0'};
    assert(tftp_parse_request(bad2, sizeof(bad2), &op, fname, sizeof(fname), mode, sizeof(mode)) < 0);

    /* Reject truncated packet */
    uint8_t bad3[] = {0x00, 0x01};
    assert(tftp_parse_request(bad3, sizeof(bad3), &op, fname, sizeof(fname), mode, sizeof(mode)) < 0);
}

static void test_data_ack_error_packets(void)
{
    uint8_t buf[TFTP_MAX_PACKET_SIZE];
    uint8_t payload[5] = {'h', 'e', 'l', 'l', 'o'};

    ssize_t len = tftp_pack_data(buf, sizeof(buf), 42, payload, sizeof(payload));
    assert(len == 9);
    assert(tftp_read_u16(buf) == TFTP_OP_DATA);
    assert(tftp_read_u16(buf + 2) == 42);
    assert(memcmp(buf + 4, payload, 5) == 0);

    /* Zero-byte final DATA packet */
    len = tftp_pack_data(buf, sizeof(buf), 43, NULL, 0);
    assert(len == 4);
    assert(tftp_read_u16(buf) == TFTP_OP_DATA);
    assert(tftp_read_u16(buf + 2) == 43);

    len = tftp_pack_ack(buf, sizeof(buf), 7);
    assert(len == 4);
    assert(tftp_read_u16(buf) == TFTP_OP_ACK);
    assert(tftp_read_u16(buf + 2) == 7);

    len = tftp_pack_error(buf, sizeof(buf), TFTP_ERR_FILE_NOT_FOUND, "Missing file");
    assert(len == 4 + 12 + 1);
    tftp_error_code_t code;
    char msg[64];
    assert(tftp_parse_error(buf, (size_t)len, &code, msg, sizeof(msg)) == 0);
    assert(code == TFTP_ERR_FILE_NOT_FOUND);
    assert(strcmp(msg, "Missing file") == 0);
}

static void test_netascii_codec_and_boundary(void)
{
    /* 1. Verify LF -> CRLF and standalone CR -> CR NUL on wire */
    const char *sample = "line1\nline2\rraw\n";
    FILE *src = tmpfile();
    assert(src != NULL);
    assert(fwrite(sample, 1, strlen(sample), src) == strlen(sample));
    rewind(src);

    tftp_reader_t reader;
    tftp_reader_init(&reader, src, TFTP_MODE_NETASCII);
    uint8_t wire[64];
    ssize_t wire_len = tftp_reader_read(&reader, wire, sizeof(wire));
    const uint8_t expected_wire[] = {
        'l','i','n','e','1','\r','\n',
        'l','i','n','e','2','\r','\0',
        'r','a','w','\r','\n'
    };
    assert(wire_len == (ssize_t)sizeof(expected_wire));
    assert(memcmp(wire, expected_wire, sizeof(expected_wire)) == 0);
    fclose(src);

    /* Decode back to Unix format and verify exact round-trip */
    FILE *dst = tmpfile();
    assert(dst != NULL);
    tftp_writer_t writer;
    tftp_writer_init(&writer, dst, TFTP_MODE_NETASCII);
    assert(tftp_writer_write(&writer, wire, (size_t)wire_len) == 0);
    assert(tftp_writer_flush(&writer) == 0);
    rewind(dst);

    char decoded[64] = {0};
    size_t dec_len = fread(decoded, 1, sizeof(decoded) - 1, dst);
    assert(dec_len == strlen(sample));
    assert(memcmp(decoded, sample, dec_len) == 0);
    fclose(dst);

    /* 2. Verify CR/LF split across a 512-byte block boundary */
    FILE *bsrc = tmpfile();
    assert(bsrc != NULL);
    uint8_t orig[513];
    memset(orig, 'A', 511);
    orig[511] = '\n';
    orig[512] = 'Z';
    assert(fwrite(orig, 1, sizeof(orig), bsrc) == sizeof(orig));
    rewind(bsrc);

    tftp_reader_init(&reader, bsrc, TFTP_MODE_NETASCII);
    uint8_t blk1[512], blk2[512];
    ssize_t n1 = tftp_reader_read(&reader, blk1, 512);
    ssize_t n2 = tftp_reader_read(&reader, blk2, 512);
    assert(n1 == 512);
    assert(blk1[511] == '\r'); /* CR ends block 1 */
    assert(n2 == 2);
    assert(blk2[0] == '\n' && blk2[1] == 'Z'); /* LF begins block 2 */
    fclose(bsrc);

    FILE *bdst = tmpfile();
    assert(bdst != NULL);
    tftp_writer_init(&writer, bdst, TFTP_MODE_NETASCII);
    assert(tftp_writer_write(&writer, blk1, (size_t)n1) == 0);
    assert(tftp_writer_write(&writer, blk2, (size_t)n2) == 0);
    assert(tftp_writer_flush(&writer) == 0);
    rewind(bdst);

    uint8_t out_buf[513];
    assert(fread(out_buf, 1, sizeof(out_buf), bdst) == sizeof(orig));
    assert(memcmp(out_buf, orig, sizeof(orig)) == 0);
    fclose(bdst);
}

static void test_path_sanitization(void)
{
    char tmpl[] = "/tmp/tftp_unit_XXXXXX";
    char *root = mkdtemp(tmpl);
    assert(root != NULL);

    char subdir[512];
    snprintf(subdir, sizeof(subdir), "%s/sub", root);
    assert(mkdir(subdir, 0755) == 0);

    char escape_link[512];
    snprintf(escape_link, sizeof(escape_link), "%s/escape", root);
    assert(symlink("/etc", escape_link) == 0);

    char out[4096];

    /* Valid relative filenames inside root */
    assert(tftp_sanitize_path(root, "readme.txt", out, sizeof(out)) == 0);
    assert(tftp_sanitize_path(root, "sub/file.bin", out, sizeof(out)) == 0);

    /* Path traversal and absolute path attacks */
    assert(tftp_sanitize_path(root, "../etc/passwd", out, sizeof(out)) < 0);
    assert(tftp_sanitize_path(root, "sub/../../etc/passwd", out, sizeof(out)) < 0);
    assert(tftp_sanitize_path(root, "/etc/passwd", out, sizeof(out)) < 0);
    assert(tftp_sanitize_path(root, "..\\secret", out, sizeof(out)) < 0);
    assert(tftp_sanitize_path(root, "sub/", out, sizeof(out)) < 0);
    assert(tftp_sanitize_path(root, "", out, sizeof(out)) < 0);

    /* Symlink escaping root directory */
    assert(tftp_sanitize_path(root, "escape/passwd", out, sizeof(out)) < 0);

    /* Cleanup */
    unlink(escape_link);
    rmdir(subdir);
    rmdir(root);
}

int main(void)
{
    printf("Running TFTP Protocol Unit Tests...\n");
    RUN_TEST(test_u16_codec);
    RUN_TEST(test_modes_and_ip);
    RUN_TEST(test_request_pack_parse);
    RUN_TEST(test_data_ack_error_packets);
    RUN_TEST(test_netascii_codec_and_boundary);
    RUN_TEST(test_path_sanitization);
    printf("All %d unit tests passed!\n", g_tests_passed);
    return 0;
}
