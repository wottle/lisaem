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

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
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
  static int trace = -1; // LISAEM_FUJINET_TRACE=1: print every FujiNet packet and decision to stderr
  if (trace < 0)
  {
    const char *e = getenv("LISAEM_FUJINET_TRACE");
    trace = (e && *e && strcmp(e, "0") != 0) ? 1 : 0;
  }
  if (trace)
    fprintf(stderr, "FujiNet[%d]: %s\n", (int)(intptr_t)ctx, msg);
  DEBUG_LOG(0, "FujiNet[%d]: %s", (int)(intptr_t)ctx, msg);
}

// M: (media) device: the floppy drive lives on the wx (C++) side
extern int fujinet_host_floppy_present(void);
extern int fujinet_host_floppy_insert(const uint8_t *data, size_t len, const char *name);
extern int fujinet_host_floppy_eject(void);

static int fj_disk_present(void *ctx)
{
  (void)ctx;
  return fujinet_host_floppy_present();
}

static int fj_disk_insert(void *ctx, const uint8_t *data, size_t len, const char *name)
{
  (void)ctx;
  return fujinet_host_floppy_insert(data, len, name);
}

static int fj_disk_eject(void *ctx)
{
  (void)ctx;
  return fujinet_host_floppy_eject();
}

static const fujibus_host_t fj_host = {fj_http_start, fj_log, fj_disk_present, fj_disk_insert, fj_disk_eject};

#ifndef __MSVCRT__
// ---- FujiNet + PseudoTTY on one port (SCC_FUJINET_PTY) ------------------------------------------------------------
// So that Serial B can be both the Lisa programs' FujiNet and the Workshop's console (which only moves to Serial B):
// what the Lisa sends is split by FujiBus's SLIP framing -- a frame runs from a C0 byte to the next C0 that closes a
// non-empty frame, and goes to the FujiNet; everything else (console text, which never contains C0) goes to the
// pseudo-tty. Towards the Lisa, the FujiNet's replies come first and the pty's input otherwise (z8530.c,
// read_port_if_ready_fujinet_pty). Don't run a FujiNet program and a console session at the same moment.
extern int write_serial_port_pty(int port, uint8_t data);
void write_serial_port_fujinet(unsigned int port, char c);
static int fp_inframe[FUJINET_PORTS], fp_len[FUJINET_PORTS];
static int fp_traced = 0; // LISAEM_FUJINET_TRACE: the first bytes each way, to see the routing

int fujinet_pty_trace(void)
{
  static int t = -1;
  if (t < 0)
  {
    const char *e = getenv("LISAEM_FUJINET_TRACE");
    t = (e && *e && strcmp(e, "0") != 0) ? 1 : 0;
  }
  return t && fp_traced < 400 ? (fp_traced++, 1) : 0;
}

void write_serial_port_fujinet_pty(unsigned int port, char c)
{
  // fp_inframe: 0 console text; 1 a C0 has come and is held, waiting to see whether a FujiBus device byte follows
  // (console output can contain C0 too: the Workshop's binary screen data); 2 inside a frame, until a closing C0.
  uint8_t b = (uint8_t)c;
  if (port >= FUJINET_PORTS)
    return;
  if (fp_inframe[port] == 2)
  {
    write_serial_port_fujinet(port, c);
    if (b == 0xC0 || ++fp_len[port] > FUJIBUS_MAX_PACKET + 16)
    {
      if (b != 0xC0 && fujinet_pty_trace())
        fprintf(stderr, "FujiNet+PTY[%u]: a frame never closed: back to the console\n", port);
      fp_inframe[port] = 0; // closed (or abandoned)
    }
    return;
  }
  if (fp_inframe[port] == 1)
  {
    int dev = (b == 0x70 || b == 0x45 || b == 0x6D || (b >= 0x71 && b <= 0x78));
    if (dev)
    {
      write_serial_port_fujinet(port, (char)0xC0); // the held opening C0, then the device byte
      write_serial_port_fujinet(port, c);
      fp_inframe[port] = 2;
      fp_len[port] = 1;
      if (fujinet_pty_trace())
        fprintf(stderr, "FujiNet+PTY[%u]: Lisa -> FujiNet frame for device %02x\n", port, b);
      return;
    }
    write_serial_port_pty((int)port, 0xC0); // not a frame after all: the C0 was console data
    fp_inframe[port] = 0;
    if (b == 0xC0)
    {
      fp_inframe[port] = 1; // ...and this one may open a frame
      return;
    }
  }
  else if (b == 0xC0)
  {
    fp_inframe[port] = 1;
    return;
  }
  {
    int r = write_serial_port_pty((int)port, b);
    if (fujinet_pty_trace())
      fprintf(stderr, "FujiNet+PTY[%u]: Lisa -> pty %02x (%c) wrote %d\n", port, b, (b >= 32 && b < 127) ? b : '.', r);
  }
}
#endif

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
#ifndef __MSVCRT__
  fp_inframe[port] = fp_len[port] = 0;
  if (getenv("LISAEM_FUJINET_TRACE"))
    fprintf(stderr, "FujiNet attached to serial port %d\n", port);
#endif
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
