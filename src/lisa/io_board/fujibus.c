/*
 * fujibus.c - FujiBus protocol responder for a serial FujiNet.  See fujibus.h.
 *
 * Behaviour (including the odd corners, such as staying silent on malformed packets and
 * NAKing CLOSE after a failed fetch) follows Tim O'Connor's PCFuji.py, which in turn
 * follows RS-232 FujiNet firmware 1.6.
 */
#include "fujibus.h"

#include <ctype.h>
#include <stdarg.h>
#include <strings.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#ifdef __MSVCRT__
#define localtime_r(t, r) (*(r) = *localtime(t), (r))
#endif

#define END 0xC0
#define ESC 0xDB
#define ESC_END 0xDC
#define ESC_ESC 0xDD
#define ACK 0x06
#define NAK 0x15

static const int FIELD_BYTES[8] = {0, 1, 2, 3, 4, 2, 4, 4};

static void flog(fujibus_t *fb, const char *fmt, ...)
{
  char buf[256];
  va_list ap;
  if (!fb->host || !fb->host->log)
    return;
  va_start(ap, fmt);
  vsnprintf(buf, sizeof buf, fmt, ap);
  va_end(ap);
  fb->host->log(fb->ctx, buf);
}

uint8_t fujibus_checksum(const uint8_t *buf, size_t n)
{
  unsigned c = 0;
  size_t i;
  for (i = 0; i < n; i++)
  {
    c += buf[i];
    c = (c >> 8) + (c & 0xFF);
  }
  return (uint8_t)(c & 0xFF);
}

/* ---- transmit queue ------------------------------------------------------ */

static void txq_put(fujibus_t *fb, uint8_t b)
{
  if (fb->tx_count >= FUJIBUS_TXQ_SIZE)
    return; /* the Lisa isn't reading; drop rather than grow */
  fb->tx[(fb->tx_head + fb->tx_count) % FUJIBUS_TXQ_SIZE] = b;
  fb->tx_count++;
}

int fujibus_tx_pop(fujibus_t *fb)
{
  int b;
  if (!fb->tx_count)
    return -1;
  b = fb->tx[fb->tx_head];
  fb->tx_head = (fb->tx_head + 1) % FUJIBUS_TXQ_SIZE;
  fb->tx_count--;
  return b;
}

static void send_reply(fujibus_t *fb, uint8_t dev, uint8_t cmd, const uint8_t *payload, size_t plen)
{
  uint8_t hdr[6];
  size_t n = 6 + plen, i;
  uint8_t sum;
  unsigned c;

  hdr[0] = dev;
  hdr[1] = cmd;
  hdr[2] = n & 0xFF;
  hdr[3] = (n >> 8) & 0xFF;
  hdr[4] = 0;
  hdr[5] = 0;
  /* checksum over header (checksum byte 0) + payload */
  c = 0;
  for (i = 0; i < 6; i++)
  {
    c += hdr[i];
    c = (c >> 8) + (c & 0xFF);
  }
  for (i = 0; i < plen; i++)
  {
    c += payload[i];
    c = (c >> 8) + (c & 0xFF);
  }
  sum = (uint8_t)(c & 0xFF);
  hdr[4] = sum;

  txq_put(fb, END);
  for (i = 0; i < 6 + plen; i++)
  {
    uint8_t b = (i < 6) ? hdr[i] : payload[i - 6];
    if (b == END)
    {
      txq_put(fb, ESC);
      txq_put(fb, ESC_END);
    }
    else if (b == ESC)
    {
      txq_put(fb, ESC);
      txq_put(fb, ESC_ESC);
    }
    else
      txq_put(fb, b);
  }
  txq_put(fb, END);
}

/* ---- helpers ------------------------------------------------------------- */

static void reset_unit(fujibus_t *fb)
{
  free(fb->data);
  free(fb->post);
  fb->data = fb->post = NULL;
  fb->data_len = fb->pos = fb->post_len = 0;
  fb->is_open = fb->failed = fb->waiting = 0;
  fb->status = 0;
  fb->chan = 0;
  fb->pending_txn = 0;
  fb->deferred_kind = 0;
  strcpy(fb->method, "GET");
  fb->spec[0] = 0;
}

/* "N1:HTTPS://host/path" -> pointer to "HTTPS://host/path" */
static const char *strip_unit(const char *spec)
{
  while (*spec == ' ')
    spec++;
  if ((spec[0] == 'N' || spec[0] == 'n') && (isdigit((unsigned char)spec[1]) && spec[2] == ':'))
    return spec + 3;
  if ((spec[0] == 'N' || spec[0] == 'n') && spec[1] == ':')
    return spec + 2;
  return spec;
}


/* ---- what the Lisa may ask the host to fetch ------------------------------ */

/* The Lisa (or a disk image it boots) can name any URL.  Without a check, that makes the
 * host fetch things only the host can reach: localhost services, LAN devices, cloud
 * metadata addresses.  So, unless LISAEM_FUJINET_ALLOW_LOCAL=1, we refuse:
 *   - URLs with userinfo, backslashes, spaces/control characters, or a host that is not
 *     plain letters/digits/dots/hyphens (so '%', '@', '\' tricks can't make our idea of
 *     the host differ from the HTTP backend's);
 *   - "localhost";
 *   - any host the system's own parser (inet_aton / inet_pton) reads as an address that
 *     is not public: that covers the decimal, hex, octal and short IPv4 forms a resolver
 *     accepts.  IPv6 literals are allowed only inside global unicast 2000::/3 (minus
 *     6to4 and Teredo, which embed IPv4 addresses);
 *   - numeric-looking hosts the system parser rejects (a backend might accept them).
 * Limits: a hostname that merely RESOLVES to a private address, and redirects to one,
 * are not caught here. */

#ifndef __MSVCRT__
#include <arpa/inet.h>
#include <netinet/in.h>
#endif

static int v4_blocked(uint32_t a) /* host byte order */
{
  unsigned o0 = a >> 24, o1 = (a >> 16) & 255;
  return o0 == 0 || o0 == 10 || o0 == 127 || o0 >= 224 || (o0 == 100 && o1 >= 64 && o1 <= 127) ||
         (o0 == 169 && o1 == 254) || (o0 == 172 && o1 >= 16 && o1 <= 31) || (o0 == 192 && o1 == 168) ||
         (o0 == 192 && o1 == 0 && ((a >> 8) & 255) == 0) /* 192.0.0.0/24 */ ||
         (o0 == 198 && (o1 == 18 || o1 == 19)) /* benchmarking */;
}

#ifdef __MSVCRT__
/* No inet_aton here: accept only strict dotted decimal (no leading zeros), refuse the rest. */
static int strict_dotted(const char *h, uint32_t *out)
{
  uint32_t a = 0;
  int n;
  const char *p = h;
  for (n = 0; n < 4; n++)
  {
    long v = 0;
    int digits = 0;
    if (!isdigit((unsigned char)*p))
      return 0;
    if (*p == '0' && isdigit((unsigned char)p[1]))
      return 0;
    while (isdigit((unsigned char)*p) && digits < 4)
    {
      v = v * 10 + (*p++ - '0');
      digits++;
    }
    if (v > 255)
      return 0;
    a = (a << 8) | (uint32_t)v;
    if (n < 3 && *p++ != '.')
      return 0;
  }
  *out = a;
  return *p == 0;
}
#endif

int fujibus_host_is_local(const char *authority)
{
  char h[256];
  size_t n, i;
  const char *port;

  if (authority[0] == '[') /* IPv6 literal */
  {
#ifdef __MSVCRT__
    return 1; /* no inet_pton in the portable core: refuse IPv6 literals on Windows */
#else
    const char *close = strchr(authority, ']');
    struct in6_addr a6;
    if (!close || (size_t)(close - authority - 1) >= sizeof h || close == authority + 1)
      return 1;
    memcpy(h, authority + 1, (size_t)(close - authority - 1));
    h[close - authority - 1] = 0;
    if (close[1] != 0 && close[1] != ':')
      return 1;
    for (port = close + 1; *port; port++)
      if (port != close + 1 && !isdigit((unsigned char)*port))
        return 1;
    if (inet_pton(AF_INET6, h, &a6) != 1)
      return 1;
    /* only global unicast 2000::/3, and not 6to4 (2002::/16) or Teredo (2001:0::/32) */
    if ((a6.s6_addr[0] & 0xE0) != 0x20)
      return 1;
    if (a6.s6_addr[0] == 0x20 && a6.s6_addr[1] == 0x02)
      return 1;
    if (a6.s6_addr[0] == 0x20 && a6.s6_addr[1] == 0x01 && a6.s6_addr[2] == 0 && a6.s6_addr[3] == 0)
      return 1;
    return 0;
#endif
  }

  n = strcspn(authority, ":");
  if (n == 0 || n >= sizeof h)
    return 1;
  memcpy(h, authority, n);
  h[n] = 0;
  port = authority + n;
  if (*port == ':')
    for (port++; *port; port++)
      if (!isdigit((unsigned char)*port))
        return 1; /* also rejects '@' (userinfo) and anything else odd after the host */
  /* host: letters, digits, dots, hyphens only (no '%', '\', '@', spaces, ...) */
  for (i = 0; i < n; i++)
    if (!isalnum((unsigned char)h[i]) && h[i] != '.' && h[i] != '-')
      return 1;
  while (n && h[n - 1] == '.') /* "localhost." */
    h[--n] = 0;
  if (!n)
    return 1;

  if (!strcasecmp(h, "localhost") || (n > 10 && !strcasecmp(h + n - 10, ".localhost")))
    return 1;

  {
    uint32_t a;
#ifndef __MSVCRT__
    struct in_addr ia;
    if (inet_aton(h, &ia)) /* the same forms the resolver turns into an address */
      return v4_blocked(ntohl(ia.s_addr));
#else
    if (strict_dotted(h, &a))
      return v4_blocked(a);
#endif
    (void)a;
  }
  /* Not an address the system parser takes, but a backend might: refuse anything that
   * looks numeric (only digits, dots and hex/0x letters with a leading digit). */
  if (isdigit((unsigned char)h[0]))
  {
    int allnum = 1;
    for (i = 0; i < n; i++)
      if (!isxdigit((unsigned char)h[i]) && h[i] != '.' && h[i] != 'x' && h[i] != 'X')
        allnum = 0;
    if (allnum)
      return 1;
  }
  return 0;
}

/* Parse scheme://host[:port]/path.  Returns 1 if http/https. */
static int parse_url(const char *url, char *host, size_t hostsz, const char **path)
{
  const char *p;
  size_t n;
  if (strncasecmp(url, "http://", 7) == 0)
    p = url + 7;
  else if (strncasecmp(url, "https://", 8) == 0)
    p = url + 8;
  else
    return 0;
  {
    const unsigned char *c;
    for (c = (const unsigned char *)url; *c; c++)
      if (*c <= 0x20 || *c == 0x7F || *c == '\\')
        return 0; /* spaces, control characters and backslashes: refuse, backends disagree on them */
  }
  n = strcspn(p, "/?#");
  if (n >= hostsz)
    return 0;
  memcpy(host, p, n);
  host[n] = 0;
  *path = p[n] ? p + n : "/";
  return 1;
}

static void adapter_config(uint8_t cfg[140])
{
  memset(cfg, 0, 140);
  memcpy(cfg + 0, "LISAEM-FUJINET", 14);
  memcpy(cfg + 33, "lisaem-host", 11);
  /* the host is this machine: loopback, so the Lisa's own web-page posts to /config
   * (the Speed menu) come back to us */
  cfg[97] = 127; cfg[98] = 0; cfg[99] = 0; cfg[100] = 1;       /* address */
  cfg[101] = 127; cfg[102] = 0; cfg[103] = 0; cfg[104] = 1;    /* gateway */
  cfg[105] = 255; cfg[106] = 255; cfg[107] = 255; cfg[108] = 0; /* netmask */
  cfg[109] = 127; cfg[110] = 0; cfg[111] = 0; cfg[112] = 1;    /* dns */
  memcpy(cfg + 125, "LisaEm FujiBus", 14);
}

/* Handle the form the Lisa posts to the FujiNet's own /config page (Speed menu). */
static void web_config(fujibus_t *fb)
{
  const char *body = fb->post ? (const char *)fb->post : "";
  size_t n = fb->post_len;
  char tmp[256];
  const char *p;
  if (n >= sizeof tmp)
    n = sizeof tmp - 1;
  memcpy(tmp, body, n);
  tmp[n] = 0;
  p = strstr(tmp, "serial_baud=");
  if (p)
  {
    fb->baud = atoi(p + 12);
    flog(fb, "web /config: serial_baud=%d noted (emulated line speed is not changed)", fb->baud);
  }
  if (strstr(tmp, "resetfuji="))
    flog(fb, "web /config: reset FujiNet (nothing to do in the emulator)");
}

/* Start the HTTP request for the current spec.  Returns 1 if started (reply deferred). */
static int begin_http(fujibus_t *fb, const char *method, int kind)
{
  char host[256];
  const char *url = strip_unit(fb->spec), *path = NULL;

  if (!parse_url(url, host, sizeof host, &path))
  {
    flog(fb, "only HTTP and HTTPS are handled; answering status 207");
    fb->data = NULL;
    fb->data_len = fb->pos = 0;
    fb->status = FUJI_ST_NOCONN;
    fb->failed = 1;
    return 0;
  }
  {
    const char *h = host;
    size_t hl = strcspn(h, ":");
    if (strcmp(path, "/config") == 0 &&
        ((hl == 9 && strncmp(h, "127.0.0.1", 9) == 0) || (hl == 9 && strncasecmp(h, "localhost", 9) == 0)))
    {
      web_config(fb);
      fb->data = NULL;
      fb->data_len = fb->pos = 0;
      fb->status = FUJI_ST_OK;
      fb->failed = 0;
      return 0;
    }
  }
  if (!fb->allow_local && fujibus_host_is_local(host))
  {
    flog(fb, "refusing %s: local or private address (set LISAEM_FUJINET_ALLOW_LOCAL=1 to allow)", host);
    fb->data = NULL;
    fb->data_len = fb->pos = 0;
    fb->status = FUJI_ST_NOCONN;
    fb->failed = 1;
    return 0;
  }
  fb->waiting = 1;
  fb->deferred_kind = kind;
  if (!fb->host || !fb->host->http_start ||
      fb->host->http_start(fb->ctx, method, url, fb->post, fb->post_len) != 0)
  {
    fb->waiting = 0;
    fb->deferred_kind = 0;
    flog(fb, "could not start the HTTP request; answering status 207");
    fb->status = FUJI_ST_NOCONN;
    fb->failed = 1;
    return 0;
  }
  return 1;
}

static void send_status(fujibus_t *fb)
{
  size_t left = fb->data_len - fb->pos;
  int st = fb->status;
  uint8_t p[4];
  size_t w = left > 65535 ? 65535 : left;
  if (fb->is_open && left == 0 && st == FUJI_ST_OK)
    st = FUJI_ST_EOF;
  p[0] = w & 0xFF;
  p[1] = (w >> 8) & 0xFF;
  p[2] = 0;
  p[3] = (uint8_t)st;
  flog(fb, "STATUS -> %u waiting, status %d", (unsigned)w, st);
  send_reply(fb, 0x71, ACK, p, 4);
}

void fujibus_http_done(fujibus_t *fb, int status, const uint8_t *data, size_t len)
{
  int kind;
  if (!fb->waiting)
    return;
  kind = fb->deferred_kind;
  fb->waiting = 0;
  fb->deferred_kind = 0;
  free(fb->data);
  fb->data = NULL;
  fb->data_len = fb->pos = 0;
  if (data && len)
  {
    fb->data = (uint8_t *)malloc(len);
    if (fb->data)
    {
      memcpy(fb->data, data, len);
      fb->data_len = len;
    }
    else
      status = FUJI_ST_NOCONN;
  }
  fb->status = status;
  fb->failed = (status != FUJI_ST_OK);
  flog(fb, "HTTP done: status %d, %u bytes", status, (unsigned)fb->data_len);
  if (kind == 1)
    send_reply(fb, 0x71, ACK, NULL, 0); /* the OPEN reply */
  else if (kind == 2)
    send_status(fb); /* the first STATUS after a POST/PUT */
}

/* ---- packet handling ----------------------------------------------------- */

static void handle(fujibus_t *fb, const uint8_t *pkt, size_t n)
{
  uint8_t dev, cmd, desc, z[FUJIBUS_MAX_PACKET];
  unsigned length;
  int npar;
  const uint8_t *params, *payload;
  size_t plen;

  if (fb->waiting)
    return; /* the Lisa shouldn't speak while we're fetching; the real device wouldn't answer either */
  if (n < 6)
  {
    flog(fb, "%u-byte packet, too short: no reply", (unsigned)n);
    return;
  }
  dev = pkt[0];
  cmd = pkt[1];
  length = pkt[2] | (pkt[3] << 8);
  desc = pkt[5];
  memcpy(z, pkt, n);
  z[4] = 0;
  if (length != n || fujibus_checksum(z, n) != pkt[4])
  {
    flog(fb, "bad frame (length says %u got %u, checksum %s): no reply", length, (unsigned)n,
         fujibus_checksum(z, n) == pkt[4] ? "ok" : "wrong");
    return;
  }
  npar = FIELD_BYTES[desc & 7];
  if ((size_t)(6 + npar) > n)
    return;
  params = pkt + 6;
  payload = pkt + 6 + npar;
  plen = n - 6 - npar;

  if (dev == 0x70)
  {
    if (cmd == 0x00)
    {
      uint8_t a[512];
      memset(a, 'A', sizeof a);
      flog(fb, "FujiNet ready? -> 512 A's");
      send_reply(fb, dev, ACK, a, sizeof a);
      return;
    }
    if (cmd == 0xE8)
    {
      uint8_t cfg[140];
      adapter_config(cfg);
      flog(fb, "adapter config?");
      send_reply(fb, dev, ACK, cfg, sizeof cfg);
      return;
    }
    if (cmd == 0xFA)
    {
      uint8_t c = 3;
      flog(fb, "WiFi status? -> 3 (connected)");
      send_reply(fb, dev, ACK, &c, 1);
      return;
    }
  }
  else if (dev == 0x45)
  {
    time_t t = time(NULL);
    struct tm tmv;
    if (npar < 1)
    {
      flog(fb, "clock command with no parameter byte: no reply");
      return;
    }
    localtime_r(&t, &tmv);
    if (cmd == 0x93)
    {
      uint8_t c[6];
      c[0] = (uint8_t)tmv.tm_mday;
      c[1] = (uint8_t)(tmv.tm_mon + 1);
      c[2] = (uint8_t)(tmv.tm_year + 1900 - 2000);
      c[3] = (uint8_t)tmv.tm_hour;
      c[4] = (uint8_t)tmv.tm_min;
      c[5] = (uint8_t)tmv.tm_sec;
      flog(fb, "clock? -> %04d-%02d-%02d %02d:%02d:%02d", tmv.tm_year + 1900, tmv.tm_mon + 1, tmv.tm_mday,
           tmv.tm_hour, tmv.tm_min, tmv.tm_sec);
      send_reply(fb, dev, ACK, c, 6);
      return;
    }
    if (cmd == 0x49)
    {
      char txt[40];
      size_t l;
      strftime(txt, sizeof txt, "%Y-%m-%dT%H:%M:%S%z", &tmv);
      l = strlen(txt) + 1;
      send_reply(fb, dev, ACK, (uint8_t *)txt, l);
      return;
    }
  }
  else if (dev == 0x71)
  {
    switch (cmd)
    {
    case 0x4F: /* OPEN */
    {
      int mode;
      char spec[512];
      size_t sl;
      if (npar < 2)
      {
        flog(fb, "OPEN without its two parameters: no reply");
        return;
      }
      mode = params[0];
      sl = strnlen((const char *)payload, plen);
      if (sl >= sizeof spec)
        sl = sizeof spec - 1;
      memcpy(spec, payload, sl);
      spec[sl] = 0;
      reset_unit(fb);
      strcpy(fb->spec, spec);
      fb->is_open = 1;
      if (mode == 8 || mode == 12 || mode == 13 || mode == 14)
      {
        /* write / both / POST / PUT: the request goes out on the first STATUS in body mode */
        strcpy(fb->method, (mode == 13 || mode == 14) ? "POST" : "PUT");
        fb->pending_txn = 1;
        fb->status = FUJI_ST_OK;
        flog(fb, "OPEN mode %d (%s) %s -> ACK", mode, fb->method, spec);
        send_reply(fb, dev, ACK, NULL, 0);
        return;
      }
      flog(fb, "OPEN %s", spec);
      fb->status = FUJI_ST_OK;
      if (!begin_http(fb, "GET", 1))
        send_reply(fb, dev, ACK, NULL, 0); /* immediate (failure or local) answer */
      return;
    }
    case 0x53: /* STATUS */
      if (fb->pending_txn && fb->chan == 0)
      {
        fb->pending_txn = 0;
        if (begin_http(fb, fb->method, 2))
          return; /* reply deferred until the host finishes */
      }
      send_status(fb);
      return;
    case 0x52: /* READ */
    {
      size_t want, left;
      if (npar < 2)
      {
        flog(fb, "READ without its count: no reply");
        return;
      }
      want = params[0] | (params[1] << 8);
      left = fb->data_len - fb->pos;
      if (!fb->is_open || want == 0 || want > left)
      {
        flog(fb, "READ %u but %u waiting (open=%d) -> NAK", (unsigned)want, (unsigned)left, fb->is_open);
        send_reply(fb, dev, NAK, NULL, 0);
        return;
      }
      send_reply(fb, dev, ACK, fb->data + fb->pos, want);
      fb->pos += want;
      return;
    }
    case 0x57: /* WRITE */
      if (fb->is_open && (fb->chan == 4 || (fb->chan == 0 && fb->pending_txn && strcmp(fb->method, "PUT") == 0)))
      {
        uint8_t *np = (uint8_t *)realloc(fb->post, fb->post_len + plen + 1);
        if (np)
        {
          memcpy(np + fb->post_len, payload, plen);
          fb->post = np;
          fb->post_len += plen;
        }
      }
      send_reply(fb, dev, ACK, NULL, 0);
      return;
    case 0x4D: /* SET_HTTP_MODE */
      if (npar < 2 || !fb->is_open)
      {
        send_reply(fb, dev, NAK, NULL, 0);
        return;
      }
      fb->chan = params[1];
      send_reply(fb, dev, ACK, NULL, 0);
      return;
    case 0x43: /* CLOSE */
    {
      int was_failed = fb->failed;
      reset_unit(fb);
      send_reply(fb, dev, was_failed ? NAK : ACK, NULL, 0);
      return;
    }
    default:
      break;
    }
  }
  else
  {
    flog(fb, "unknown device %02X -> NAK", dev);
    send_reply(fb, 0x00, NAK, NULL, 0);
    return;
  }
  flog(fb, "device %02X command %02X not handled -> NAK", dev, cmd);
  send_reply(fb, dev, NAK, NULL, 0);
}

/* ---- public -------------------------------------------------------------- */

void fujibus_init(fujibus_t *fb, const fujibus_host_t *host, void *ctx)
{
  memset(fb, 0, sizeof *fb);
  fb->host = host;
  fb->ctx = ctx;
  strcpy(fb->method, "GET");
  fb->baud = 9600;
  {
    const char *e = getenv("LISAEM_FUJINET_ALLOW_LOCAL");
    fb->allow_local = (e && *e && strcmp(e, "0") != 0);
  }
}

void fujibus_free(fujibus_t *fb)
{
  free(fb->data);
  free(fb->post);
  fb->data = fb->post = NULL;
}

void fujibus_rx_byte(fujibus_t *fb, uint8_t b)
{
  if (b == END)
  {
    if (fb->in_frame && fb->rx_len && !fb->overflow)
      handle(fb, fb->rx, fb->rx_len);
    fb->rx_len = 0;
    fb->esc = 0;
    fb->overflow = 0;
    fb->in_frame = 1; /* a closing C0 may also open the next frame */
    return;
  }
  if (!fb->in_frame)
    return; /* stray byte outside any frame */
  if (fb->esc)
  {
    b = (b == ESC_END) ? END : (b == ESC_ESC) ? ESC : b;
    fb->esc = 0;
  }
  else if (b == ESC)
  {
    fb->esc = 1;
    return;
  }
  if (fb->rx_len < sizeof fb->rx)
    fb->rx[fb->rx_len++] = b;
  else
    fb->overflow = 1;
}
