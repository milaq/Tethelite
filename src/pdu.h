#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "config.h"

typedef struct {
    uint8_t data[360];
    int len;
    int part;
    int total;
    int chars;
} pdu_part_t;

typedef struct {
    char from[32];
    char text[2048];
    int parts;
    int ref;
    int seq;
    bool concatenated;
    char ts[24];
} pdu_deliver_t;

/* Returns the number of parts (1..max_parts), or a negative error code.
 * `smsc` may be NULL/empty to use the modem's stored SMSC. */
int pdu_encode_submit(const char *to, const char *smsc, const char *text,
                      pdu_part_t *parts, int max_parts);
int pdu_decode_deliver(const uint8_t *pdu, int len, pdu_deliver_t *out);
int pdu_decode_hex(const char *hex, pdu_deliver_t *out);
