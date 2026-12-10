#include "pdu.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "util.h"

/* GSM 03.38 default alphabet (septet -> Unicode code point). */
static const uint16_t gsm_basic[128] = {
    0x0040, 0x00A3, 0x0024, 0x00A5, 0x00E8, 0x00E9, 0x00F9, 0x00EC,
    0x00F2, 0x00C7, 0x000A, 0x00D8, 0x00F8, 0x000D, 0x00C5, 0x00E5,
    0x0394, 0x005F, 0x03A6, 0x0393, 0x039B, 0x03A9, 0x03A0, 0x03A8,
    0x03A3, 0x0398, 0x039E, 0x001B, 0x00C6, 0x00E6, 0x00DF, 0x00C9,
    0x0020, 0x0021, 0x0022, 0x0023, 0x00A4, 0x0025, 0x0026, 0x0027,
    0x0028, 0x0029, 0x002A, 0x002B, 0x002C, 0x002D, 0x002E, 0x002F,
    0x0030, 0x0031, 0x0032, 0x0033, 0x0034, 0x0035, 0x0036, 0x0037,
    0x0038, 0x0039, 0x003A, 0x003B, 0x003C, 0x003D, 0x003E, 0x003F,
    0x00A1, 0x0041, 0x0042, 0x0043, 0x0044, 0x0045, 0x0046, 0x0047,
    0x0048, 0x0049, 0x004A, 0x004B, 0x004C, 0x004D, 0x004E, 0x004F,
    0x0050, 0x0051, 0x0052, 0x0053, 0x0054, 0x0055, 0x0056, 0x0057,
    0x0058, 0x0059, 0x005A, 0x00C4, 0x00D6, 0x00D1, 0x00DC, 0x00A7,
    0x00BF, 0x0061, 0x0062, 0x0063, 0x0064, 0x0065, 0x0066, 0x0067,
    0x0068, 0x0069, 0x006A, 0x006B, 0x006C, 0x006D, 0x006E, 0x006F,
    0x0070, 0x0071, 0x0072, 0x0073, 0x0074, 0x0075, 0x0076, 0x0077,
    0x0078, 0x0079, 0x007A, 0x00E4, 0x00F6, 0x00F1, 0x00FC, 0x00E0,
};

/* Extension table: index = extension code, value = code point (0 = absent). */
static const uint16_t gsm_ext[128] = {
    [0x0A] = 0x000C, [0x14] = 0x005E, [0x28] = 0x007B, [0x29] = 0x007D,
    [0x2F] = 0x005C, [0x3C] = 0x005B, [0x3D] = 0x007E, [0x3E] = 0x005D,
    [0x40] = 0x007C, [0x65] = 0x20AC,
};

static int utf8_decode(const uint8_t *s, int len, uint32_t *cp)
{
    if (len <= 0) {
        return -1;
    }
    uint8_t c = s[0];
    if (c < 0x80) {
        *cp = c;
        return 1;
    }
    if ((c & 0xE0) == 0xC0 && len >= 2) {
        *cp = ((uint32_t)(c & 0x1F) << 6) | (s[1] & 0x3F);
        return 2;
    }
    if ((c & 0xF0) == 0xE0 && len >= 3) {
        *cp = ((uint32_t)(c & 0x0F) << 12) | ((uint32_t)(s[1] & 0x3F) << 6) | (s[2] & 0x3F);
        return 3;
    }
    if ((c & 0xF8) == 0xF0 && len >= 4) {
        *cp = ((uint32_t)(c & 0x07) << 18) | ((uint32_t)(s[1] & 0x3F) << 12) |
              ((uint32_t)(s[2] & 0x3F) << 6) | (s[3] & 0x3F);
        return 4;
    }
    return -1;
}

static int utf8_emit(uint32_t cp, char *out, int max)
{
    if (cp < 0x80) {
        if (max < 1) return 0;
        out[0] = (char)cp;
        return 1;
    }
    if (cp < 0x800) {
        if (max < 2) return 0;
        out[0] = (char)(0xC0 | (cp >> 6));
        out[1] = (char)(0x80 | (cp & 0x3F));
        return 2;
    }
    if (cp < 0x10000) {
        if (max < 3) return 0;
        out[0] = (char)(0xE0 | (cp >> 12));
        out[1] = (char)(0x80 | ((cp >> 6) & 0x3F));
        out[2] = (char)(0x80 | (cp & 0x3F));
        return 3;
    }
    if (cp <= 0x10FFFF) {
        if (max < 4) return 0;
        out[0] = (char)(0xF0 | (cp >> 18));
        out[1] = (char)(0x80 | ((cp >> 12) & 0x3F));
        out[2] = (char)(0x80 | ((cp >> 6) & 0x3F));
        out[3] = (char)(0x80 | (cp & 0x3F));
        return 4;
    }
    return 0;
}

static int gsm_find_basic(uint32_t cp)
{
    for (int i = 0; i < 128; i++) {
        if (gsm_basic[i] == cp) {
            return i;
        }
    }
    return -1;
}

static int gsm_find_ext(uint32_t cp)
{
    for (int i = 0; i < 128; i++) {
        if (gsm_ext[i] == cp) {
            return i;
        }
    }
    return -1;
}

static int gsm_encode(const char *text, uint8_t *sept, int max)
{
    const uint8_t *p = (const uint8_t *)text;
    int len = (int)strlen(text);
    int used = 0;
    int i = 0;
    while (i < len) {
        uint32_t cp = 0;
        int adv = utf8_decode(p + i, len - i, &cp);
        if (adv < 0) {
            return -1;
        }
        int code = gsm_find_basic(cp);
        if (code >= 0) {
            if (used + 1 > max) return -2;
            sept[used++] = (uint8_t)code;
        } else {
            int ext = gsm_find_ext(cp);
            if (ext < 0) {
                return -3; /* not representable in GSM 7-bit */
            }
            if (used + 2 > max) return -2;
            sept[used++] = 0x1B;
            sept[used++] = (uint8_t)ext;
        }
        i += adv;
    }
    return used;
}

static int ucs2_encode(const char *text, uint16_t *units, int max)
{
    const uint8_t *p = (const uint8_t *)text;
    int len = (int)strlen(text);
    int used = 0;
    int i = 0;
    while (i < len) {
        uint32_t cp = 0;
        int adv = utf8_decode(p + i, len - i, &cp);
        if (adv < 0) {
            return -1;
        }
        if (cp <= 0xFFFF) {
            if (used + 1 > max) return -2;
            units[used++] = (uint16_t)cp;
        } else if (cp <= 0x10FFFF) {
            if (used + 2 > max) return -2;
            cp -= 0x10000;
            units[used++] = (uint16_t)(0xD800 | (cp >> 10));
            units[used++] = (uint16_t)(0xDC00 | (cp & 0x3FF));
        } else {
            return -1;
        }
        i += adv;
    }
    return used;
}

static int pack_septets(const uint8_t *sept, int n, uint8_t *out)
{
    int bytes = (n * 7 + 7) / 8;
    memset(out, 0, bytes);
    for (int i = 0; i < n; i++) {
        int bit = i * 7;
        int idx = bit / 8;
        int shift = bit % 8;
        uint8_t v = sept[i] & 0x7F;
        out[idx] |= (uint8_t)(v << shift);
        if (shift > 1 && idx + 1 < bytes) {
            out[idx + 1] |= (uint8_t)(v >> (8 - shift));
        }
    }
    return bytes;
}

static int unpack_septets(const uint8_t *data, int len, int offset, uint8_t *out, int max)
{
    int n = 0;
    for (int i = 0; i < max; i++) {
        int bit = (offset + i) * 7;
        int idx = bit / 8;
        int shift = bit % 8;
        if (idx >= len) {
            break;
        }
        uint16_t v = data[idx];
        if (idx + 1 < len) {
            v |= (uint16_t)data[idx + 1] << 8;
        }
        out[n++] = (uint8_t)((v >> shift) & 0x7F);
    }
    return n;
}

static int bcd_byte(uint8_t b)
{
    return (b & 0x0F) * 10 + (b >> 4);
}

static void make_udh(uint8_t *udh, int ref, int total, int seq)
{
    udh[0] = 0x05; /* UDHL */
    udh[1] = 0x00; /* concatenated short messages, 8-bit reference */
    udh[2] = 0x03; /* IE data length */
    udh[3] = (uint8_t)ref;
    udh[4] = (uint8_t)total;
    udh[5] = (uint8_t)seq;
}

static void udh_to_septets(const uint8_t udh[6], uint8_t *sept)
{
    uint64_t v = 0;
    for (int i = 0; i < 6; i++) {
        v |= (uint64_t)udh[i] << (8 * i);
    }
    for (int i = 0; i < 7; i++) {
        sept[i] = (uint8_t)((v >> (7 * i)) & 0x7F);
    }
}

/* Encode the SMSC address field.  A missing value writes length 0, which
 * tells the modem to use its stored SMSC. */
static int encode_smsc(const char *smsc, uint8_t *p, int pos)
{
    char norm[24];
    if (!smsc || !smsc[0] || !util_normalize_phone(smsc, norm, sizeof(norm))) {
        p[pos++] = 0x00;
        return pos;
    }
    const char *digits = norm;
    bool intl = false;
    if (*digits == '+') {
        intl = true;
        digits++;
    }
    int n = (int)strlen(digits);
    if (n < 3 || n > 20) {
        p[pos++] = 0x00;
        return pos;
    }
    p[pos++] = (uint8_t)(1 + (n + 1) / 2); /* TOA + BCD digits */
    p[pos++] = intl ? 0x91 : 0x81;
    for (int i = 0; i < n; i += 2) {
        int d1 = digits[i] - '0';
        int d2 = (i + 1 < n) ? digits[i + 1] - '0' : 0x0F;
        p[pos++] = (uint8_t)((d2 << 4) | d1);
    }
    return pos;
}

/* Build one SMS-SUBMIT PDU. */
static int build_pdu(const char *number, const char *smsc, bool ucs2,
                     const uint8_t *septets, int septet_count,
                     const uint16_t *units, int unit_count, const uint8_t *udh, int udh_len,
                     pdu_part_t *out)
{
    char norm[24];
    if (!util_normalize_phone(number, norm, sizeof(norm))) {
        return -1;
    }
    const char *digits = norm;
    bool intl = false;
    if (*digits == '+') {
        intl = true;
        digits++;
    }
    int n = (int)strlen(digits);
    if (n < 3 || n > 20) {
        return -1;
    }

    uint8_t *p = out->data;
    int pos = 0;
    pos = encode_smsc(smsc, p, pos);
    p[pos++] = udh ? 0x41 : 0x01;
    p[pos++] = 0x00; /* TP-MR */
    p[pos++] = (uint8_t)n;
    p[pos++] = intl ? 0x91 : 0x81;
    for (int i = 0; i < n; i += 2) {
        int d1 = digits[i] - '0';
        int d2 = (i + 1 < n) ? digits[i + 1] - '0' : 0x0F;
        p[pos++] = (uint8_t)((d2 << 4) | d1);
    }
    p[pos++] = 0x00; /* TP-PID */
    p[pos++] = ucs2 ? 0x08 : 0x00; /* TP-DCS */

    if (ucs2) {
        int udl = unit_count * 2 + (udh ? udh_len : 0);
        if (udl > 140) {
            return -1;
        }
        p[pos++] = (uint8_t)udl;
        if (udh) {
            memcpy(p + pos, udh, udh_len);
            pos += udh_len;
        }
        for (int i = 0; i < unit_count; i++) {
            p[pos++] = (uint8_t)(units[i] >> 8);
            p[pos++] = (uint8_t)(units[i] & 0xFF);
        }
    } else {
        uint8_t sept[176];
        int sn = 0;
        if (udh) {
            uint8_t hdr[7];
            udh_to_septets(udh, hdr);
            memcpy(sept, hdr, 7);
            sn = 7;
        }
        if (sn + septet_count > (int)sizeof(sept)) {
            return -1;
        }
        memcpy(sept + sn, septets, septet_count);
        sn += septet_count;
        int udl = sn;
        if (udl > 160) {
            return -1;
        }
        p[pos++] = (uint8_t)udl;
        int bytes = pack_septets(sept, sn, p + pos);
        pos += bytes;
    }
    out->len = pos;
    return pos;
}

int pdu_encode_submit(const char *to, const char *smsc, const char *text,
                      pdu_part_t *parts, int max_parts)
{
    if (!to || !text || !text[0] || !parts || max_parts < 1) {
        return -1;
    }
    char norm[24];
    if (!util_normalize_phone(to, norm, sizeof(norm))) {
        return -1;
    }
    size_t tlen = strlen(text);
    if (tlen == 0 || tlen > MAX_SMS_TEXT_LEN) {
        return -2;
    }

    uint8_t *sept = malloc(tlen * 2 + 8);
    if (!sept) {
        return -4;
    }
    int sn = gsm_encode(text, sept, (int)(tlen * 2 + 8));
    if (sn < 0) {
        free(sept);
        /* Fall back to UCS-2. */
        uint16_t *units = malloc((tlen * 2 + 8) * sizeof(uint16_t));
        if (!units) {
            return -4;
        }
        int un = ucs2_encode(text, units, (int)(tlen * 2 + 8));
        if (un <= 0) {
            free(units);
            return -2;
        }
        int parts_n;
        if (un <= 70) {
            parts_n = 1;
            parts[0].part = 1;
            parts[0].total = 1;
            parts[0].chars = un;
            if (build_pdu(to, smsc, true, NULL, 0, units, un, NULL, 0, &parts[0]) < 0) {
                free(units);
                return -4;
            }
        } else {
            int chunks[MAX_SMS_PARTS + 8];
            int nchunks = 0;
            int off = 0;
            while (off < un && nchunks < max_parts) {
                int chunk = un - off;
                if (chunk > 67) {
                    chunk = 67;
                }
                /* do not split a UTF-16 surrogate pair */
                if (off + chunk < un && chunk > 0 &&
                    units[off + chunk - 1] >= 0xD800 && units[off + chunk - 1] <= 0xDBFF) {
                    chunk--;
                }
                if (chunk <= 0) {
                    break;
                }
                chunks[nchunks++] = chunk;
                off += chunk;
            }
            if (off < un || nchunks == 0) {
                free(units);
                return -3;
            }
            parts_n = nchunks;
            int ref = (int)(util_now_ms() & 0xFF);
            int off2 = 0;
            for (int i = 0; i < nchunks; i++) {
                uint8_t udh[6];
                make_udh(udh, ref, nchunks, i + 1);
                parts[i].part = i + 1;
                parts[i].total = nchunks;
                parts[i].chars = chunks[i];
                if (build_pdu(to, smsc, true, NULL, 0, units + off2, chunks[i], udh, 6, &parts[i]) < 0) {
                    free(units);
                    return -4;
                }
                off2 += chunks[i];
            }
        }
        free(units);
        return parts_n;
    }

    int parts_n;
    if (sn <= 160) {
        parts_n = 1;
        parts[0].part = 1;
        parts[0].total = 1;
        parts[0].chars = sn;
        if (build_pdu(to, smsc, false, sept, sn, NULL, 0, NULL, 0, &parts[0]) < 0) {
            free(sept);
            return -4;
        }
    } else {
        int chunks[MAX_SMS_PARTS + 8];
        int nchunks = 0;
        int off = 0;
        while (off < sn && nchunks < max_parts) {
            int chunk = sn - off;
            if (chunk > 153) {
                chunk = 153;
            }
            /* Do not split a GSM extension escape sequence. */
            if (off + chunk < sn && chunk > 0 && sept[off + chunk - 1] == 0x1B) {
                chunk--;
            }
            if (chunk <= 0) {
                break;
            }
            chunks[nchunks++] = chunk;
            off += chunk;
        }
        if (off < sn || nchunks == 0) {
            free(sept);
            return -3;
        }
        parts_n = nchunks;
        int ref = (int)(util_now_ms() & 0xFF);
        int off2 = 0;
        for (int i = 0; i < nchunks; i++) {
            uint8_t udh[6];
            make_udh(udh, ref, nchunks, i + 1);
            parts[i].part = i + 1;
            parts[i].total = nchunks;
            parts[i].chars = chunks[i];
            if (build_pdu(to, smsc, false, sept + off2, chunks[i], NULL, 0, udh, 6, &parts[i]) < 0) {
                free(sept);
                return -4;
            }
            off2 += chunks[i];
        }
    }
    free(sept);
    return parts_n;
}

static int decode_gsm_septets(const uint8_t *sept, int n, char *out, int outlen)
{
    int o = 0;
    for (int i = 0; i < n; i++) {
        uint32_t cp;
        if (sept[i] == 0x1B) {
            if (i + 1 >= n) {
                break;
            }
            uint8_t ext = sept[++i];
            cp = (ext < 128 && gsm_ext[ext]) ? gsm_ext[ext] : 0x003F;
        } else {
            cp = gsm_basic[sept[i] & 0x7F];
            if (cp == 0) {
                cp = 0x003F;
            }
        }
        int adv = utf8_emit(cp, out + o, outlen - o - 1);
        if (adv <= 0) {
            break;
        }
        o += adv;
    }
    out[o] = '\0';
    return o;
}

static int decode_ucs2(const uint8_t *data, int len, char *out, int outlen)
{
    int o = 0;
    for (int i = 0; i + 1 < len; i += 2) {
        uint32_t cp = ((uint32_t)data[i] << 8) | data[i + 1];
        if (cp >= 0xD800 && cp <= 0xDBFF && i + 3 < len) {
            uint32_t lo = ((uint32_t)data[i + 2] << 8) | data[i + 3];
            if (lo >= 0xDC00 && lo <= 0xDFFF) {
                cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
                i += 2;
            }
        }
        int adv = utf8_emit(cp, out + o, outlen - o - 1);
        if (adv <= 0) {
            break;
        }
        o += adv;
    }
    out[o] = '\0';
    return o;
}

int pdu_decode_deliver(const uint8_t *pdu, int len, pdu_deliver_t *out)
{
    if (!pdu || len < 3 || !out) {
        return -1;
    }
    memset(out, 0, sizeof(*out));
    int pos = 0;
    int smsc_len = pdu[pos++];
    if (pos + smsc_len > len) {
        return -1;
    }
    pos += smsc_len;

    if (pos >= len) {
        return -1;
    }
    uint8_t fo = pdu[pos++];
    if ((fo & 0x03) != 0x00) {
        return -2; /* not an SMS-DELIVER */
    }
    bool udhi = (fo & 0x40) != 0;

    if (pos + 1 >= len) {
        return -1;
    }
    int oa_len = pdu[pos++];
    uint8_t toa = pdu[pos++];
    bool alnum = ((toa & 0x70) == 0x50);
    /* TP-OA length is the number of useful semi-octets, including for an
     * alphanumeric address.  "congstar", for example, is 8 GSM-7 chars =
     * 14 semi-octets = 7 packed bytes. */
    int addr_bytes = (oa_len + 1) / 2;
    if (pos + addr_bytes > len) {
        return -1;
    }
    if (alnum) {
        uint8_t sept[32];
        int septets = (oa_len * 4) / 7;
        if (septets > (int)sizeof(sept)) {
            septets = sizeof(sept);
        }
        int n = unpack_septets(pdu + pos, addr_bytes, 0, sept, septets);
        decode_gsm_septets(sept, n, out->from, sizeof(out->from));
    } else {
        int o = 0;
        if ((toa & 0x70) == 0x10 && o + 1 < (int)sizeof(out->from)) {
            out->from[o++] = '+';
        }
        for (int i = 0; i < oa_len; i++) {
            uint8_t b = pdu[pos + i / 2];
            int d = (i % 2 == 0) ? (b & 0x0F) : (b >> 4);
            if (d == 0x0F) {
                break;
            }
            if (d > 9) {
                break;
            }
            if (o + 1 < (int)sizeof(out->from)) {
                out->from[o++] = (char)('0' + d);
            }
        }
        out->from[o] = '\0';
    }
    pos += addr_bytes;

    if (pos + 2 > len) {
        return -1;
    }
    pos++; /* TP-PID */
    uint8_t dcs = pdu[pos++];

    if (pos + 7 > len) {
        return -1;
    }
    int year = bcd_byte(pdu[pos]) + 2000;
    int mon = bcd_byte(pdu[pos + 1]);
    int day = bcd_byte(pdu[pos + 2]);
    int hour = bcd_byte(pdu[pos + 3]);
    int min = bcd_byte(pdu[pos + 4]);
    int sec = bcd_byte(pdu[pos + 5]);
    uint8_t tzb = pdu[pos + 6];
    int tz_sign = (tzb & 0x08) ? -1 : 1;
    int tz_mag = ((tzb & 0x07) * 10) + (tzb >> 4);
    int tz_quarters = tz_sign * tz_mag;
    pos += 7;
    if (mon >= 1 && mon <= 12 && day >= 1 && day <= 31 && hour < 24 && min < 60 && sec < 60) {
        time_t t = util_epoch_from_local(year, mon, day, hour, min, sec, tz_quarters);
        util_iso8601_from_epoch(t, out->ts, sizeof(out->ts));
    }

    if (pos >= len) {
        return -1;
    }
    int udl = pdu[pos++];
    int ud_start = pos;

    int ref = 0, total = 0, seq = 0;
    bool concat = false;
    int udh_septets = 0;
    int udh_bytes = 0;
    if (udhi && ud_start < len) {
        int udhl = pdu[ud_start];
        udh_bytes = udhl + 1;
        if (ud_start + udh_bytes <= len) {
            int i = 1;
            while (i + 1 < udh_bytes) {
                int iei = pdu[ud_start + i];
                int iel = pdu[ud_start + i + 1];
                if (iei == 0x00 && iel == 0x03 && i + 4 < udh_bytes) {
                    ref = pdu[ud_start + i + 2];
                    total = pdu[ud_start + i + 3];
                    seq = pdu[ud_start + i + 4];
                    concat = true;
                }
                if (iel <= 0) {
                    break;
                }
                i += 2 + iel;
            }
        } else {
            udh_bytes = 0;
        }
        udh_septets = (udh_bytes * 8 + 6) / 7;
    }

    bool ucs2 = ((dcs & 0x0C) == 0x08);
    if (ucs2) {
        int skip = udh_bytes;
        int text_bytes = udl - skip;
        if (text_bytes < 0) {
            text_bytes = 0;
        }
        if (ud_start + skip + text_bytes > len) {
            text_bytes = len - ud_start - skip;
        }
        if (text_bytes > 0) {
            decode_ucs2(pdu + ud_start + skip, text_bytes, out->text, sizeof(out->text));
        }
    } else {
        int sept_count = udl - udh_septets;
        if (sept_count < 0) {
            sept_count = 0;
        }
        int avail = len - ud_start;
        uint8_t sept[512];
        if (sept_count > (int)sizeof(sept)) {
            sept_count = sizeof(sept);
        }
        int n = unpack_septets(pdu + ud_start, avail, udh_septets, sept, sept_count);
        decode_gsm_septets(sept, n, out->text, sizeof(out->text));
    }

    out->parts = total > 0 ? total : 1;
    out->ref = ref;
    out->seq = seq;
    out->concatenated = concat;
    return 0;
}

int pdu_decode_hex(const char *hex, pdu_deliver_t *out)
{
    uint8_t buf[512];
    int n = util_unhex(hex, buf, sizeof(buf));
    if (n < 0) {
        return -1;
    }
    return pdu_decode_deliver(buf, n, out);
}
