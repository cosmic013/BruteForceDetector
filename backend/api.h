/*
 * api.h - turns one HTTP request (method, path, body) for /api/... into a
 * JSON response. It knows nothing about sockets, so it can be unit-tested
 * without a network (see tests/test_api.c and tests/test_auth.c).
 */
#ifndef API_H
#define API_H

#include "app.h"
#include "json.h"

#define SESSION_COOKIE "as_session"

/* Everything the API needs to know about one request. */
typedef struct {
    const char *method;          /* "GET", "POST", ...                          */
    const char *path;            /* "/api/state", may contain "?query"          */
    const char *body;            /* form data or CSV text ("" if none)          */
    double wall_now;             /* platform_seconds() at request time          */
    long long epoch_now;         /* platform_local_epoch() at request time      */
    const char *client_ip;       /* address of the socket peer (never trusted
                                    from a header)                             */
    const char *cookie;          /* the Cookie header value, or NULL            */
    int csrf_header;             /* 1 if "X-Requested-With: AuthShield" was sent */
} ApiRequest;

/* Extra response headers the server must send. */
typedef struct {
    char set_cookie[160];        /* "" = none                                    */
    long long retry_after;       /* > 0: send "Retry-After: N"                   */
} ApiExtras;

/* Returns the HTTP status code and fills response with a JSON body. */
int api_handle_request(App *app, const ApiRequest *request, StrBuf *response, ApiExtras *extras);

/* Short form used by older tests: client 127.0.0.1, no cookie, CSRF header
 * present, local time from platform_local_epoch(). */
int api_handle(App *app, const char *method, const char *path, const char *body,
               double wall_now, StrBuf *response);

/* Builds the full dashboard state (the GET /api/state body). */
void api_build_state(const App *app, StrBuf *out);

#endif
