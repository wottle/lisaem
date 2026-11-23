/**************************************************************************************\
*                                                                                      *
*              The Lisa Emulator Project                                              *
*                                                                                      *
*           This program is free software; you can redistribute it and/or              *
*           modify it under the terms of the GNU General Public License                *
*           as published by the Free Software Foundation; either version 2             *
*           of the License, or (at your option) any later version.                     *
*                                                                                      *
*                          Z8530 SCC FujiNet backend                                   *
*                                                                                      *
* Lets a Lisa serial port talk to an emulated RS-232 FujiNet, such as the one the      *
* LisaFuji, LisaCheckers etc. programs by Tim O'Connor expect.  The protocol itself    *
* lives in fujibus.c; HTTP fetches are done by the host (src/host/wxui/fujinet_http.cpp)*
\**************************************************************************************/

#include <vars.h>
#include <z8530_structs.h>

#include "fujibus.h"

#define FUJINET_PORTS 2

static fujibus_t fj[FUJINET_PORTS];
static unsigned fj_gen[FUJINET_PORTS]; // bumped on every (re)initialisation so late HTTP answers are dropped
static int fj_active[FUJINET_PORTS];

// implemented in the wx (C++) side
extern int fujinet_host_http_start(int port, unsigned gen, const char *method, const char *url,
                                   const uint8_t *body, size_t len);
extern void fujinet_host_http_cancel(int port);

static int fj_http_start(void *ctx, const char *method, const char *url, const uint8_t *body, size_t len)
{
  int port = (int)(intptr_t)ctx;
  return fujinet_host_http_start(port, fj_gen[port], method, url, body, len);
}

static void fj_log(void *ctx, const char *msg)
{
  DEBUG_LOG(0, "FujiNet[%d]: %s", (int)(intptr_t)ctx, msg);
}

static const fujibus_host_t fj_host = {fj_http_start, fj_log};

void init_fujinet_serial_port(int port)
{
  if (port < 0 || port >= FUJINET_PORTS)
    return;
  if (fj_active[port])
  {
    fujinet_host_http_cancel(port);
    fujibus_free(&fj[port]);
  }
  fj_gen[port]++;
  fujibus_init(&fj[port], &fj_host, (void *)(intptr_t)port);
  fj_active[port] = 1;
  ALERT_LOG(0, "FujiNet attached to serial port %d", port);
}

// Called by the host when an HTTP request started via fujinet_host_http_start finishes.
void fujinet_http_complete(int port, unsigned gen, int status, const uint8_t *data, size_t len)
{
  if (port < 0 || port >= FUJINET_PORTS || !fj_active[port] || gen != fj_gen[port])
    return; // port was reconfigured meanwhile
  fujibus_http_done(&fj[port], status, data, len);
}

// -1 if nothing is waiting for the Lisa
int fujinet_poll_byte(unsigned int port)
{
  if (port >= FUJINET_PORTS || !fj_active[port])
    return -1;
  return fujibus_tx_pop(&fj[port]);
}

char read_serial_port_fujinet(unsigned int port)
{
  int c = fujinet_poll_byte(port);
  return (c >= 0) ? (char)c : 0;
}

void write_serial_port_fujinet(unsigned int port, char c)
{
  if (port >= FUJINET_PORTS || !fj_active[port])
    return;
  fujibus_rx_byte(&fj[port], (uint8_t)c);
}
