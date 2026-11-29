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
  /* M: (media) device.  All three are NULL on a host that cannot mount diskettes, and the
   * Lisa is then told "not supported". */
  int (*media_disk_present)(void *ctx);   /* 1 if a diskette is in the drive */
  int (*media_insert)(void *ctx, const uint8_t *data, size_t len, const char *name); /* 0 = inserted */
  int (*media_eject)(void *ctx);          /* 0 = ejected */
} fujibus_host_t;

/* ---- M: (media) device, device byte 0x6D ------------------------------------------
 * Commands (the Lisa speaks first, one reply each, ACK or NAK as on the other devices):
 *   'M' MOUNT   payload "<format>\0<sha256 hex or empty>\0<https url>\0"
 *               ACK + 1 byte FUJI_MOUNT_*.  Only started (0) means a download is under way.
 *   'E' EJECT   ACK + 1 byte FUJI_EJECT_*.  OK means "eject requested": in LisaEm that is the eject-button
 *               interrupt, and the Lisa OS unclamps the disk a moment later, so poll STATUS until
 *               disk_in_drive is 0 before sending MOUNT.
 *   'S' STATUS  ACK + [state, error, disk_in_drive, name_len, size(4, little endian), name...]
 *               name and size describe the mounted image.
 * The download goes through the host's http_start (so N: and M: share one HTTP slot), is
 * capped at FUJI_MEDIA_MAX bytes, checked as a Disk Copy 4.2 image, optionally against its
 * SHA-256, then handed to media_insert. */
#define FUJIBUS_DEV_MEDIA 0x6D
#define FUJI_MEDIA_MAX (1024 * 1024)

#define FUJI_MOUNT_STARTED 0
#define FUJI_MOUNT_DISK_PRESENT 1
#define FUJI_MOUNT_BUSY 2
#define FUJI_MOUNT_BAD_REQUEST 3 /* bad url (not https, local, odd characters) or bad sha256 */
#define FUJI_MOUNT_BAD_FORMAT 4
#define FUJI_MOUNT_UNSUPPORTED 5 /* the host cannot mount, or could not start the download */

#define FUJI_EJECT_OK 0
#define FUJI_EJECT_NO_DISK 1
#define FUJI_EJECT_BUSY 2
#define FUJI_EJECT_FAILED 3

#define FUJI_MEDIA_IDLE 0
#define FUJI_MEDIA_DOWNLOADING 1
#define FUJI_MEDIA_MOUNTED 2
#define FUJI_MEDIA_ERROR 3

#define FUJI_MERR_NONE 0
#define FUJI_MERR_DOWNLOAD 1    /* no answer, or an HTTP error */
#define FUJI_MERR_TOO_BIG 2
#define FUJI_MERR_NOT_DC42 3
#define FUJI_MERR_SHA256 4
#define FUJI_MERR_INSERT 5      /* the host could not insert it (a diskette arrived meanwhile) */
#define FUJI_MERR_INTERRUPTED 6 /* an N: request took the HTTP slot */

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

  /* M: media device */
  int media_state, media_err, media_busy; /* media_busy: our download is the one in flight */
  char media_sha[65];
  char media_name[64];
  uint32_t media_size;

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

/* SHA-256 of a buffer (used to check downloaded images). */
void fujibus_sha256(const uint8_t *data, size_t len, uint8_t out[32]);

/* Exposed for tests. */
uint8_t fujibus_checksum(const uint8_t *buf, size_t n);

#endif
