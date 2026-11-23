/*
 * fujibus.h - FujiBus protocol responder for a serial FujiNet ("RS-232 FujiNet")
 *
 * Pure C, no emulator dependencies, so it can be unit tested on its own.
 *
 * The wire protocol is the one the Lisa tools by Tim O'Connor (LisaFuji, LisaCheckers
 * and others, https://github.com/GyroPilot/Apple-LisaFuji, MIT) speak to an RS-232
 * FujiNet, as reimplemented by his PCFuji.py test stand-in:
 *   - frames are delimited by 0xC0, with 0xC0 -> DB DC and 0xDB -> DB DD inside;
 *   - packet = device, command, length(lo,hi), checksum, descriptor, params, payload;
 *   - checksum = 8-bit one's complement sum over the packet with the checksum byte 0;
 *   - the Lisa always speaks first and gets one ACK (0x06) / NAK (0x15) reply.
 *
 * HTTP is done by the host through two callbacks; the reply to OPEN (or to the first
 * STATUS of a POST/PUT) is held back until the host calls fujibus_http_done().
 */
#ifndef FUJIBUS_H
#define FUJIBUS_H 1

#include <stddef.h>
#include <stdint.h>

#define FUJIBUS_MAX_PACKET 1100       /* largest packet we accept from the Lisa      */
#define FUJIBUS_TXQ_SIZE 8192         /* bytes of encoded reply waiting for the Lisa */

/* status codes the N: device reports in STATUS byte 3 */
#define FUJI_ST_OK 1
#define FUJI_ST_EOF 136
#define FUJI_ST_NOTFOUND 170
#define FUJI_ST_NOCONN 207

typedef struct fujibus fujibus_t;

typedef struct
{
  /* Begin an HTTP request.  Return 0 if it was started (the host must later call
   * fujibus_http_done()), nonzero if it could not be started (the Lisa sees status 207). */
  int (*http_start)(void *ctx, const char *method, const char *url,
                    const uint8_t *body, size_t body_len);
  /* Optional log sink; may be NULL. */
  void (*log)(void *ctx, const char *msg);
} fujibus_host_t;

struct fujibus
{
  const fujibus_host_t *host;
  void *ctx;

  /* deframer */
  uint8_t rx[FUJIBUS_MAX_PACKET];
  size_t rx_len;
  int in_frame, esc, overflow;

  /* encoded reply bytes for the Lisa (ring) */
  uint8_t tx[FUJIBUS_TXQ_SIZE];
  size_t tx_head, tx_count;

  /* N1: network unit */
  int is_open, failed, waiting; /* waiting: an HTTP request is in flight */
  uint8_t *data;
  size_t data_len, pos;
  int status;
  char method[8];
  int chan; /* 0 body, 4 post data */
  int pending_txn; /* POST/PUT waiting for first STATUS in body mode */
  char spec[512];
  uint8_t *post;
  size_t post_len;
  int deferred_kind; /* what to reply with when http completes: 0 none, 1 OPEN(ACK), 2 STATUS */

  int baud; /* last serial_baud= seen on /config; informational */
  int allow_local; /* LISAEM_FUJINET_ALLOW_LOCAL: let the Lisa reach local/private addresses */
};

void fujibus_init(fujibus_t *fb, const fujibus_host_t *host, void *ctx);
void fujibus_free(fujibus_t *fb);

/* Feed one byte that the Lisa transmitted. */
void fujibus_rx_byte(fujibus_t *fb, uint8_t b);

/* Next byte to send to the Lisa, or -1 if none is ready. */
int fujibus_tx_pop(fujibus_t *fb);

/* Host finished the request begun via http_start.  status is FUJI_ST_*; data may be NULL. */
void fujibus_http_done(fujibus_t *fb, int status, const uint8_t *data, size_t len);

/* 1 if a URL authority (host[:port], maybe with userinfo) is one the host should not fetch for the Lisa. */
int fujibus_host_is_local(const char *authority);

/* Exposed for tests. */
uint8_t fujibus_checksum(const uint8_t *buf, size_t n);

#endif
