/**************************************************************************************\
*  FujiNet HTTP support for the Lisa Emulator: does the web fetches that the emulated   *
*  RS-232 FujiNet (src/lisa/io_board/fujibus.c) asks for, using wxWebRequest.           *
*                                                                                       *
*  Everything here runs on the UI thread, which is also the thread that runs the        *
*  emulation, so no locking is needed.                                                  *
*                                                                                       *
*  GNU GPL v2 or later, like the rest of LisaEm.                                        *
\**************************************************************************************/

#include <wx/wx.h>
#include <wx/webrequest.h>
#include <wx/mstream.h>
#include <wx/sharedptr.h>
#include <wx/timer.h>

#include <stdint.h>
#include <stddef.h>

// Status codes the N: device reports (see fujibus.h)
#define FUJI_ST_OK 1
#define FUJI_ST_NOTFOUND 170
#define FUJI_ST_NOCONN 207

#define FUJI_HTTP_TIMEOUT_MS 12000        // the Lisa tools wait 15 s for an OPEN
#define FUJI_MAX_BODY (4 * 1024 * 1024)   // refuse to buffer more than this

extern "C" void fujinet_http_complete(int port, unsigned gen, int status, const uint8_t *data, size_t len);

namespace
{
class FujiHttp : public wxEvtHandler
{
public:
  wxWebRequest req[2];
  unsigned gen[2];
  wxTimer *timer[2];

  FujiHttp()
  {
    for (int i = 0; i < 2; i++)
    {
      gen[i] = 0;
      timer[i] = new wxTimer(this, 1000 + i);
    }
    Bind(wxEVT_WEBREQUEST_STATE, &FujiHttp::OnState, this);
    Bind(wxEVT_TIMER, &FujiHttp::OnTimeout, this);
  }

  ~FujiHttp()
  {
    for (int i = 0; i < 2; i++)
      delete timer[i];
  }

  void OnTimeout(wxTimerEvent &e)
  {
    int port = e.GetId() - 1000;
    if (port >= 0 && port < 2 && req[port].IsOk())
      req[port].Cancel(); // arrives as State_Cancelled -> status 207
  }

  void OnState(wxWebRequestEvent &e)
  {
    int port = e.GetId();
    if (port < 0 || port > 1)
      return;

    int status = 0;
    switch (e.GetState())
    {
    case wxWebRequest::State_Completed:
    {
      const wxWebResponse resp = e.GetResponse();
      int http = resp.GetStatus();
      status = (http >= 200 && http < 300) ? FUJI_ST_OK : FUJI_ST_NOTFOUND;
      break;
    }
    case wxWebRequest::State_Unauthorized:
      status = FUJI_ST_NOTFOUND;
      break;
    case wxWebRequest::State_Failed:
    case wxWebRequest::State_Cancelled:
      status = FUJI_ST_NOCONN;
      break;
    default: // State_Idle / State_Active: not final
      return;
    }

    timer[port]->Stop();

    // read the body (error pages included, as the real FujiNet hands them over)
    wxMemoryBuffer body;
    if (e.GetState() == wxWebRequest::State_Completed || e.GetState() == wxWebRequest::State_Unauthorized)
    {
      wxInputStream *in = e.GetResponse().GetStream();
      if (in)
      {
        char buf[4096];
        while (body.GetDataLen() < FUJI_MAX_BODY)
        {
          in->Read(buf, sizeof buf);
          size_t n = in->LastRead();
          if (!n)
            break;
          body.AppendData(buf, n);
        }
      }
    }

    unsigned g = gen[port];
    req[port] = wxWebRequest(); // drop our reference
    fujinet_http_complete(port, g, status, (const uint8_t *)body.GetData(), body.GetDataLen());
  }
};

FujiHttp *g_fuji_http = NULL;
} // namespace

extern "C" int fujinet_host_http_start(int port, unsigned gen, const char *method, const char *url,
                                       const uint8_t *body, size_t len)
{
  if (port < 0 || port > 1)
    return 1;
  // wxWebSession::GetDefault() picks the platform backend (URLSession, WinHTTP or libcurl);
  // CreateRequest() below gives an invalid request if there is none, which we report as a failure.
  if (!g_fuji_http)
    g_fuji_http = new FujiHttp();

  // The Lisa tools send "HTTPS://..." in capitals; some backends want a lowercase scheme.
  wxString u = wxString::FromUTF8(url);
  int sep = u.Find(wxT("://"));
  if (sep != wxNOT_FOUND)
    u = u.Left(sep).Lower() + u.Mid(sep);

  g_fuji_http->gen[port] = gen;
  wxWebRequest r = wxWebSession::GetDefault().CreateRequest(g_fuji_http, u, port);
  if (!r.IsOk())
    return 1;

  r.SetMethod(wxString::FromUTF8(method));
  r.SetHeader(wxT("User-Agent"), wxT("LisaEm-FujiNet"));
  if (body && len)
  {
    // SetData takes ownership of the stream
    r.SetData(new wxMemoryInputStream(body, len), wxT("application/x-www-form-urlencoded"), (wxFileOffset)len);
  }

  g_fuji_http->req[port] = r;
  g_fuji_http->timer[port]->StartOnce(FUJI_HTTP_TIMEOUT_MS);
  r.Start();
  return 0;
}

extern "C" void fujinet_host_http_cancel(int port)
{
  if (!g_fuji_http || port < 0 || port > 1)
    return;
  g_fuji_http->timer[port]->Stop();
  if (g_fuji_http->req[port].IsOk())
    g_fuji_http->req[port].Cancel();
}
