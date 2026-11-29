/**************************************************************************************\
*  FujiNet HTTP support for the Lisa Emulator: does the web fetches that the emulated   *
*  RS-232 FujiNet (src/lisa/io_board/fujibus.c) asks for, using wxWebRequest (Windows).   *
*                                                                                       *
*  Everything here runs on the UI thread, which is also the thread that runs the        *
*  emulation, so no locking is needed.                                                  *
*                                                                                       *
*  GNU GPL v2 or later, like the rest of LisaEm.                                        *
\**************************************************************************************/

#ifdef __WXMSW__
// Windows: wxWebRequest. It follows redirects and resolves names itself, so the local-address
// check in fujibus.c covers only the URL the Lisa sent, not redirects or what a name resolves to.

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

#else
// ======================================================================================
//  Everything except Windows: run the host's curl command.
//
//  Why curl and not wxWebRequest: the guest must not be able to reach local or private
//  addresses (fujibus.c checks the URL the Lisa sends), and that check has to hold for
//  redirects and for what a hostname resolves to. wxWebRequest follows redirects itself and
//  connects to whatever the name resolves to, so neither can be checked. Here instead:
//    - curl never follows a redirect; a 3xx comes back to us, and the Location is checked
//      like a URL from the Lisa (at most 5 hops, and https never falls back to http);
//    - each hop's host is resolved here (on a worker thread, so the emulation never waits
//      on DNS), every address must be public, and curl is pinned to the address we checked
//      with --resolve, so it cannot resolve the name again to something else;
//    - --noproxy '*': a proxy would resolve the name itself and bypass that check.
//  LISAEM_FUJINET_ALLOW_LOCAL=1 switches the address checks off, as in fujibus.c.
//
//  curl is started without a shell (an argv array), so the URL cannot be interpreted by
//  one. -q ignores any .curlrc, -g stops [] {} being treated as URL patterns, and --url
//  takes a URL that starts with '-'.
//
//  The request state and the processes live on the UI thread, which is also the thread
//  that runs the emulation, so no locking is needed; the resolver thread only hands its
//  answer back with CallAfter. Output is read from a pipe on a 20 ms timer, and at the
//  end, so the emulation never waits on the network.
// ======================================================================================

#include <wx/wx.h>
#include <wx/process.h>
#include <wx/timer.h>
#include <wx/filename.h>
#include <wx/file.h>
#include <wx/stream.h>

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <string>
#include <vector>
#include <thread>
#include <sys/types.h>
#include <sys/socket.h>
#include <netdb.h>
#include <arpa/inet.h>
#include <netinet/in.h>

// Status codes the N: device reports (see fujibus.h)
#define FUJI_ST_OK 1
#define FUJI_ST_NOTFOUND 170
#define FUJI_ST_NOCONN 207

#define FUJI_HTTP_TIMEOUT_S 12          // per hop; the Lisa tools wait 15 s for an OPEN
#define FUJI_KILL_AFTER_MS 15000        // backstop if curl's own --max-time doesn't end it
#define FUJI_MAX_BODY (4 * 1024 * 1024) // refuse to buffer more than this
#define FUJI_MAX_HOPS 5                 // redirects followed

extern "C" void fujinet_http_complete(int port, unsigned gen, int status, const uint8_t *data, size_t len);
extern "C" int fujibus_host_is_local(const char *authority);

namespace
{
class FujiCurl;
FujiCurl *g_fuji_http = NULL;

static bool allow_local()
{
  const char *e = getenv("LISAEM_FUJINET_ALLOW_LOCAL");
  return e && *e && strcmp(e, "0") != 0;
}

// "scheme://authority/rest" -> scheme (lowercase), authority, host, port. false if not http(s).
static bool split_url(const std::string &url, std::string &scheme, std::string &authority, std::string &host, int &port)
{
  size_t sep = url.find("://");
  if (sep == std::string::npos)
    return false;
  scheme = url.substr(0, sep);
  for (size_t i = 0; i < scheme.size(); i++)
    scheme[i] = (char)tolower((unsigned char)scheme[i]);
  if (scheme != "http" && scheme != "https")
    return false;
  size_t a = sep + 3, e = url.find_first_of("/?#", a);
  authority = url.substr(a, e == std::string::npos ? std::string::npos : e - a);
  if (authority.empty() || authority.find('@') != std::string::npos)
    return false;
  port = (scheme == "https") ? 443 : 80;
  std::string h = authority;
  size_t colon;
  if (!h.empty() && h[0] == '[') // IPv6 literal
  {
    size_t close = h.find(']');
    if (close == std::string::npos)
      return false;
    if (close + 1 < h.size() && h[close + 1] == ':')
      port = atoi(h.c_str() + close + 2);
    host = h.substr(1, close - 1);
  }
  else
  {
    if ((colon = h.find(':')) != std::string::npos)
    {
      port = atoi(h.c_str() + colon + 1);
      h = h.substr(0, colon);
    }
    host = h;
  }
  return !host.empty() && port > 0 && port < 65536;
}

// One request as the Lisa made it, plus where it is in following redirects.
struct FujiReq
{
  unsigned gen;
  unsigned seq; // bumped whenever the request is replaced or cancelled: stale answers are ignored
  std::string method, url, body;
  bool https_only; // the first URL was https: never follow a redirect down to http
  int hops;
  FujiReq() : gen(0), seq(0), https_only(false), hops(0) {}
};

// One running curl. wxProcess deletes itself in OnTerminate, as wx's own examples do.
class FujiProc : public wxProcess
{
public:
  int port;
  unsigned seq;
  long pid;
  long long started_ms;
  bool overflow;
  bool superseded; // a newer request replaced this one: finish quietly
  std::string out;
  wxString tmpfile; // request body, removed when curl ends

  FujiProc(int p, unsigned s) : wxProcess(wxPROCESS_DEFAULT), port(p), seq(s), pid(0), started_ms(0),
                                 overflow(false), superseded(false)
  {
    Redirect();
  }

  // read what curl has written so far; with 'final', read to the end of the pipe
  void Drain(bool final)
  {
    wxInputStream *in = GetInputStream();
    if (!in)
      return;
    char buf[8192];
    for (int i = 0; i < 64 || final; i++) // bounded per tick: the UI thread runs the emulation too
    {
      if (!final && !in->CanRead())
        break;
      in->Read(buf, sizeof buf);
      size_t n = in->LastRead();
      if (!n)
        break;
      out.append(buf, n);
      if (out.size() > (size_t)FUJI_MAX_BODY + 4096)
      {
        overflow = true;
        wxProcess::Kill((int)pid, wxSIGKILL);
        break;
      }
    }
  }

  void OnTerminate(int WXUNUSED(pid_), int exitcode) wxOVERRIDE;
};

class FujiCurl : public wxEvtHandler
{
public:
  FujiProc *cur[2];
  wxTimer *timer[2];
  FujiReq req[2];
  bool active[2]; // a request is in flight on this port (resolving, or curl running)

  FujiCurl()
  {
    for (int i = 0; i < 2; i++)
    {
      cur[i] = NULL;
      active[i] = false;
      timer[i] = new wxTimer(this, 1000 + i);
    }
    Bind(wxEVT_TIMER, &FujiCurl::OnPoll, this);
  }

  ~FujiCurl()
  {
    for (int i = 0; i < 2; i++)
      delete timer[i];
  }

  void OnPoll(wxTimerEvent &e)
  {
    int port = e.GetId() - 1000;
    if (port < 0 || port > 1 || !cur[port])
      return;
    FujiProc *p = cur[port];
    p->Drain(false);
    if (wxGetLocalTimeMillis().GetValue() - p->started_ms > FUJI_KILL_AFTER_MS)
      wxProcess::Kill((int)p->pid, wxSIGKILL); // arrives in OnTerminate as a failure
  }

  void Finish(int port, int status, const uint8_t *data, size_t len)
  {
    active[port] = false;
    fujinet_http_complete(port, req[port].gen, status, data, len);
  }

  // Drop whatever is running or resolving on this port.
  void Abandon(int port)
  {
    req[port].seq++;
    timer[port]->Stop();
    if (cur[port])
    {
      FujiProc *old = cur[port];
      old->superseded = true;
      cur[port] = NULL;
      wxProcess::Kill((int)old->pid, wxSIGKILL);
    }
    active[port] = false;
  }

  void StartHop(int port);
  void Resolved(int port, unsigned seq, bool ok, const std::vector<std::string> &addrs);
  void RunCurl(int port, const std::string &pin);
};

// ---- the resolver thread: getaddrinfo, then back to the UI thread ----
static void resolve_thread(int port, unsigned seq, std::string host)
{
  std::vector<std::string> addrs;
  struct addrinfo hints, *res = NULL;
  memset(&hints, 0, sizeof hints);
  hints.ai_family = AF_UNSPEC;
  hints.ai_socktype = SOCK_STREAM;
  bool ok = (getaddrinfo(host.c_str(), NULL, &hints, &res) == 0 && res);
  if (ok)
    for (struct addrinfo *p = res; p; p = p->ai_next)
    {
      char txt[INET6_ADDRSTRLEN + 2];
      if (p->ai_family == AF_INET)
        inet_ntop(AF_INET, &((struct sockaddr_in *)p->ai_addr)->sin_addr, txt, sizeof txt);
      else if (p->ai_family == AF_INET6)
      {
        txt[0] = '[';
        inet_ntop(AF_INET6, &((struct sockaddr_in6 *)p->ai_addr)->sin6_addr, txt + 1, sizeof txt - 2);
        strcat(txt, "]");
      }
      else
        continue;
      addrs.push_back(txt);
    }
  if (res)
    freeaddrinfo(res);
  if (addrs.empty())
    ok = false;
  if (wxTheApp)
    wxTheApp->CallAfter([port, seq, ok, addrs]() {
      if (g_fuji_http)
        g_fuji_http->Resolved(port, seq, ok, addrs);
    });
}

void FujiCurl::StartHop(int port)
{
  FujiReq &r = req[port];
  std::string scheme, authority, host;
  int p;
  if (!split_url(r.url, scheme, authority, host, p) || (r.https_only && scheme != "https") ||
      (!allow_local() && fujibus_host_is_local(authority.c_str())))
  {
    Finish(port, FUJI_ST_NOCONN, NULL, 0);
    return;
  }
  active[port] = true;
  std::thread(resolve_thread, port, r.seq, host).detach();
}

void FujiCurl::Resolved(int port, unsigned seq, bool ok, const std::vector<std::string> &addrs)
{
  if (port < 0 || port > 1 || !active[port] || seq != req[port].seq)
    return; // replaced or cancelled while resolving
  if (!ok)
  {
    Finish(port, FUJI_ST_NOCONN, NULL, 0);
    return;
  }
  // every address the name has must be public, because curl may try any of them
  if (!allow_local())
    for (size_t i = 0; i < addrs.size(); i++)
      if (fujibus_host_is_local(addrs[i].c_str()))
      {
        Finish(port, FUJI_ST_NOCONN, NULL, 0);
        return;
      }
  RunCurl(port, addrs[0]);
}

void FujiCurl::RunCurl(int port, const std::string &pin)
{
  FujiReq &r = req[port];
  std::string scheme, authority, host;
  int p;
  if (!split_url(r.url, scheme, authority, host, p))
  {
    Finish(port, FUJI_ST_NOCONN, NULL, 0);
    return;
  }

  FujiProc *proc = new FujiProc(port, r.seq);

  // the request body goes through a private temp file (mkstemp: mode 0600), so there is no
  // stdin pipe for curl to leave half-read
  std::string datafile;
  bool has_body = (r.method != "GET" && !r.body.empty());
  if (has_body)
  {
    proc->tmpfile = wxFileName::CreateTempFileName(wxT("lisaemfuji"));
    wxFile f;
    if (proc->tmpfile.IsEmpty() || !f.Open(proc->tmpfile, wxFile::write) ||
        f.Write(r.body.data(), r.body.size()) != r.body.size())
    {
      if (!proc->tmpfile.IsEmpty())
        wxRemoveFile(proc->tmpfile);
      proc->tmpfile.Clear();
      delete proc;
      Finish(port, FUJI_ST_NOCONN, NULL, 0);
      return;
    }
    f.Close();
    datafile = std::string("@") + (const char *)proc->tmpfile.ToUTF8();
  }

  std::vector<std::string> a;
  a.push_back("curl");
  a.push_back("-q"); // must be first: ignore any .curlrc
  a.push_back("-s");
  a.push_back("-g");
  a.push_back("--noproxy");
  a.push_back("*");
  // no --location: redirects come back to us and are checked
  a.push_back("--connect-timeout");
  a.push_back("8");
  a.push_back("--max-time");
  a.push_back(std::to_string(FUJI_HTTP_TIMEOUT_S));
  a.push_back("--proto");
  a.push_back("=http,https");
  a.push_back("--max-filesize");
  a.push_back(std::to_string(FUJI_MAX_BODY));
  a.push_back("-A");
  a.push_back("LisaEm-FujiNet");
  // pin the connection to the address we checked (not needed for an address literal)
  struct in_addr tmp4;
  struct in6_addr tmp6;
  if (!inet_pton(AF_INET, host.c_str(), &tmp4) && !inet_pton(AF_INET6, host.c_str(), &tmp6))
  {
    a.push_back("--resolve");
    a.push_back(host + ":" + std::to_string(p) + ":" + pin);
  }
  a.push_back("-o");
  a.push_back("-");
  // after the body: newline, the redirect target (3xx only), newline, the 3-digit status ("000" if none)
  a.push_back("-w");
  a.push_back("\\n%{redirect_url}\\n%{http_code}");
  if (r.method != "GET")
  {
    a.push_back("-X");
    a.push_back(r.method);
  }
  if (has_body)
  {
    a.push_back("-H");
    a.push_back("Content-Type: application/x-www-form-urlencoded");
    a.push_back("--data-binary");
    a.push_back(datafile);
  }
  a.push_back("--url");
  a.push_back(r.url);

  std::vector<const char *> argv;
  for (size_t i = 0; i < a.size(); i++)
    argv.push_back(a[i].c_str());
  argv.push_back(NULL);

  proc->started_ms = wxGetLocalTimeMillis().GetValue();
  long pid = wxExecute(&argv[0], wxEXEC_ASYNC, proc);
  if (pid <= 0)
  {
    if (!proc->tmpfile.IsEmpty())
      wxRemoveFile(proc->tmpfile);
    proc->tmpfile.Clear();
    delete proc;
    Finish(port, FUJI_ST_NOCONN, NULL, 0);
    return;
  }
  proc->pid = pid;
  cur[port] = proc;
  timer[port]->Start(20);
}

void FujiProc::OnTerminate(int WXUNUSED(pid_), int exitcode)
{
  Drain(true);

  if (!tmpfile.IsEmpty())
    wxRemoveFile(tmpfile);

  if (superseded || !g_fuji_http || g_fuji_http->cur[port] != this)
  {
    delete this; // replaced or cancelled: nothing to report
    return;
  }
  FujiCurl *fc = g_fuji_http;
  fc->cur[port] = NULL;
  fc->timer[port]->Stop();
  FujiReq &r = fc->req[port];

  // out = body, '\n', redirect URL (empty unless a 3xx), '\n', 3-digit status. The URL has no
  // newline in it, so the last '\n' before the final one is the one we printed ourselves.
  int http = 0;
  std::string redirect;
  size_t body_len = 0;
  if (exitcode == 0 && !overflow && out.size() >= 5)
  {
    const char *c = out.data() + out.size() - 3;
    size_t nl = out.size() - 4; // the '\n' before the status
    if (isdigit((unsigned char)c[0]) && isdigit((unsigned char)c[1]) && isdigit((unsigned char)c[2]) &&
        out[nl] == '\n')
    {
      size_t first = out.rfind('\n', nl - 1);
      if (first != std::string::npos)
      {
        http = (c[0] - '0') * 100 + (c[1] - '0') * 10 + (c[2] - '0');
        redirect = out.substr(first + 1, nl - first - 1);
        body_len = first;
      }
    }
  }

  if (http >= 300 && http < 400 && !redirect.empty())
  {
    if (++r.hops > FUJI_MAX_HOPS)
      fc->Finish(port, FUJI_ST_NOCONN, NULL, 0);
    else
    {
      r.url = redirect; // checked, resolved and pinned again in StartHop / Resolved
      if (http == 303 || ((http == 301 || http == 302) && r.method == "POST"))
      {
        r.method = "GET"; // as browsers and curl do
        r.body.clear();
      }
      fc->StartHop(port);
    }
  }
  else if (http == 0)
    fc->Finish(port, FUJI_ST_NOCONN, NULL, 0);
  else
  {
    // error pages are handed over too, as the real FujiNet does
    fc->Finish(port, (http >= 200 && http < 300) ? FUJI_ST_OK : FUJI_ST_NOTFOUND, (const uint8_t *)out.data(),
               body_len);
  }
  delete this;
}
} // namespace

extern "C" int fujinet_host_http_start(int port, unsigned gen, const char *method, const char *url,
                                       const uint8_t *body, size_t len)
{
  if (port < 0 || port > 1 || !method || !url)
    return 1;
  std::string m(method);
  if (m != "GET" && m != "POST" && m != "PUT" && m != "DELETE")
    return 1;

  // The Lisa tools send "HTTPS://..." in capitals; curl wants a lowercase scheme for --proto.
  std::string u(url);
  size_t sep = u.find("://");
  if (sep != std::string::npos)
    for (size_t i = 0; i < sep; i++)
      u[i] = (char)tolower((unsigned char)u[i]);
  std::string scheme, authority, host;
  int p;
  if (!split_url(u, scheme, authority, host, p))
    return 1;

  if (!allow_local() && fujibus_host_is_local(authority.c_str()))
    return 1; // refused here, so the Lisa gets its answer the usual way
  if (!g_fuji_http)
    g_fuji_http = new FujiCurl();
  FujiCurl *fc = g_fuji_http;

  fc->Abandon(port); // a new request on this port replaces the old one
  FujiReq &r = fc->req[port];
  r.gen = gen;
  r.method = m;
  r.url = u;
  r.body.assign((const char *)body, (body && len) ? len : 0);
  r.https_only = (scheme == "https");
  r.hops = 0;
  fc->StartHop(port);
  return 0;
}

extern "C" void fujinet_host_http_cancel(int port)
{
  if (!g_fuji_http || port < 0 || port > 1)
    return;
  g_fuji_http->Abandon(port);
}

#endif // __WXMSW__
