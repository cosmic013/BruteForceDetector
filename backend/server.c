/*
 * server.c - minimal HTTP server on top of sockets.
 *
 * WINDOWS (Winsock) functions used - explained for the viva:
 *   WSAStartup(MAKEWORD(2,2), &data) : loads the Winsock library, version 2.2.
 *                                      MUST be called before any socket call.
 *   socket(AF_INET, SOCK_STREAM, 0)  : creates a TCP socket (IPv4, stream).
 *   bind(...)                        : attaches the socket to 127.0.0.1:port.
 *                                      127.0.0.1 = this computer only.
 *   listen(socket, backlog)          : start accepting connection requests.
 *   select(...)                      : wait (with a timeout) until a socket is
 *                                      ready. Lets ONE thread both serve
 *                                      requests and keep the simulation moving.
 *   accept(...)                      : take one waiting client connection.
 *   recv(...) / send(...)            : read / write bytes on the connection.
 *   closesocket(s)                   : close a socket (Windows name for close).
 *   WSACleanup()                     : unload Winsock when the program ends.
 * On Linux/macOS the same calls exist (close instead of closesocket, no
 * WSAStartup/WSACleanup), so only a few lines differ - see #ifdef _WIN32.
 *
 * Request handling: read the request line ("GET /path HTTP/1.1") and the
 * headers until the empty line, read Content-Length bytes of body, answer,
 * close the connection ("Connection: close" - one request per connection).
 *
 * ONE THREAD: requests are handled one after another, never at the same
 * time, so two requests can never change the detector or the user table
 * concurrently - no locks are needed (see docs/AUTH.md, "Concurrency").
 *
 * Client IP: taken from accept() (the real TCP peer address). Headers such
 * as X-Forwarded-For are ignored, because any client can write them.
 * Passwords: the request buffer is overwritten with zeros before it is freed,
 * and nothing about a request is ever printed or logged.
 */
#ifdef _WIN32
  #include <winsock2.h>
  #include <ws2tcpip.h>
  typedef SOCKET socket_t;
  #define CLOSE_SOCKET closesocket
  #define SOCKET_IS_INVALID(s) ((s) == INVALID_SOCKET)
#else
  #define _POSIX_C_SOURCE 200809L
  #include <sys/types.h>
  #include <sys/socket.h>
  #include <sys/select.h>
  #include <sys/time.h>
  #include <netinet/in.h>
  #include <arpa/inet.h>
  #include <unistd.h>
  #include <signal.h>
  typedef int socket_t;
  #define INVALID_SOCKET (-1)
  #define CLOSE_SOCKET close
  #define SOCKET_IS_INVALID(s) ((s) < 0)
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include "server.h"
#include "api.h"
#include "json.h"
#include "platform.h"

static socket_t listener = INVALID_SOCKET;

int server_startup(void) {
#ifdef _WIN32
    WSADATA data;
    return WSAStartup(MAKEWORD(2, 2), &data) == 0;
#else
    signal(SIGPIPE, SIG_IGN);   /* writing to a closed browser tab must not kill us */
    return 1;
#endif
}

void server_cleanup(void) {
#ifdef _WIN32
    WSACleanup();
#endif
}

int server_open_host(const char *host, int first_port, int tries, int *chosen_port) {
    int any = (host != NULL && strcmp(host, "0.0.0.0") == 0);
    for (int port = first_port; port < first_port + tries; port++) {
        socket_t s = socket(AF_INET, SOCK_STREAM, 0);
        if (SOCKET_IS_INVALID(s)) return 0;
#ifndef _WIN32
        /* Linux only: allow an immediate restart after closing. Not used on
         * Windows, where SO_REUSEADDR would let two programs share a port. */
        int yes = 1;
        setsockopt(s, SOL_SOCKET, SO_REUSEADDR, (const char *)&yes, sizeof yes);
#endif
        struct sockaddr_in address;
        memset(&address, 0, sizeof address);
        address.sin_family = AF_INET;
        address.sin_addr.s_addr = htonl(any ? INADDR_ANY : INADDR_LOOPBACK);
        address.sin_port = htons((unsigned short)port);      /* network byte order */

        if (bind(s, (struct sockaddr *)&address, sizeof address) == 0 && listen(s, 16) == 0) {
            listener = s;
            *chosen_port = port;
            return 1;
        }
        CLOSE_SOCKET(s);              /* port busy: try the next one */
    }
    return 0;
}

int server_open(int first_port, int tries, int *chosen_port) {
    return server_open_host("127.0.0.1", first_port, tries, chosen_port);
}

void server_close(void) {
    if (!SOCKET_IS_INVALID(listener)) CLOSE_SOCKET(listener);
    listener = INVALID_SOCKET;
}

/* Wait until s can be read, at most timeout_ms. 1 ready, 0 timeout, -1 error. */
static int wait_readable(socket_t s, int timeout_ms) {
    fd_set read_set;
    struct timeval timeout;
    FD_ZERO(&read_set);
    FD_SET(s, &read_set);
    timeout.tv_sec = timeout_ms / 1000;
    timeout.tv_usec = (timeout_ms % 1000) * 1000;
    /* first argument: highest socket + 1 (ignored by Windows) */
    return select((int)s + 1, &read_set, NULL, NULL, &timeout);
}

/* send() may write only part of the data, so loop until everything is sent. */
static void send_all(socket_t client, const char *data, size_t length) {
    while (length > 0) {
        int chunk = length > 65536 ? 65536 : (int)length;
        int sent = send(client, data, chunk, 0);
        if (sent <= 0) return;                /* browser went away */
        data += sent;
        length -= (size_t)sent;
    }
}

static const char *status_text(int status) {
    switch (status) {
    case 200: return "OK";
    case 201: return "Created";
    case 400: return "Bad Request";
    case 401: return "Unauthorized";
    case 403: return "Forbidden";
    case 404: return "Not Found";
    case 405: return "Method Not Allowed";
    case 409: return "Conflict";
    case 413: return "Payload Too Large";
    case 429: return "Too Many Requests";
    default:  return "Internal Server Error";
    }
}

/* Security headers on every answer:
 *   nosniff          - the browser must trust our Content-Type
 *   DENY             - the dashboard may not be shown inside another site's frame
 *   CSP              - only our own scripts may run (no inline <script>)
 *   no-referrer      - addresses are not leaked to other sites */
#define SECURITY_HEADERS \
    "X-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\nReferrer-Policy: no-referrer\r\n" \
    "Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; " \
    "img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'\r\n"

static void send_response_ex(socket_t client, int status, const char *content_type,
                             const char *body, size_t body_length, const ApiExtras *extras) {
    char header[1024];
    int n = snprintf(header, sizeof header,
                     "HTTP/1.0 %d %s\r\nContent-Type: %s\r\nContent-Length: %lu\r\n"
                     "Cache-Control: no-store\r\nConnection: close\r\n" SECURITY_HEADERS,
                     status, status_text(status), content_type, (unsigned long)body_length);
    if (extras != NULL && extras->set_cookie[0] != '\0')
        n += snprintf(header + n, sizeof header - (size_t)n, "Set-Cookie: %s\r\n", extras->set_cookie);
    if (extras != NULL && extras->retry_after > 0)
        n += snprintf(header + n, sizeof header - (size_t)n, "Retry-After: %lld\r\n", extras->retry_after);
    n += snprintf(header + n, sizeof header - (size_t)n, "\r\n");
    send_all(client, header, (size_t)n);
    if (body_length > 0) send_all(client, body, body_length);
}

static void send_response(socket_t client, int status, const char *content_type,
                          const char *body, size_t body_length) {
    send_response_ex(client, status, content_type, body, body_length, NULL);
}

static void send_json_error(socket_t client, int status, const char *message) {
    char body[160];
    int n = snprintf(body, sizeof body, "{\"ok\":false,\"error\":\"%s\"}", message);
    send_response(client, status, "application/json", body, (size_t)n);
}

/* ---- static files from frontend/ ---- */

static const char *content_type_for(const char *path) {
    static const char *types[][2] = {
        {".html", "text/html; charset=utf-8"}, {".css", "text/css; charset=utf-8"},
        {".js", "application/javascript; charset=utf-8"}, {".svg", "image/svg+xml"},
    };
    const char *dot = strrchr(path, '.');
    for (int i = 0; dot != NULL && i < 4; i++)
        if (strcmp(dot, types[i][0]) == 0) return types[i][1];
    return "application/octet-stream";
}

static void serve_file(socket_t client, const char *frontend_dir, const char *url_path) {
    char path[512];
    char clean[256];
    copy_text(clean, (int)sizeof clean, url_path);
    char *query = strchr(clean, '?');
    if (query != NULL) *query = '\0';
    /* Security: refuse anything that tries to climb out of frontend/ */
    if (strstr(clean, "..") != NULL || strchr(clean, '\\') != NULL || strchr(clean, ':') != NULL) {
        send_json_error(client, 403, "forbidden path");
        return;
    }
    if (strcmp(clean, "/") == 0) copy_text(clean, (int)sizeof clean, "/index.html");
    snprintf(path, sizeof path, "%s%s", frontend_dir, clean);

    FILE *file = fopen(path, "rb");
    if (file == NULL) {
        send_json_error(client, 404, "file not found");
        return;
    }
    StrBuf content;
    char chunk[8192];
    size_t got;
    sb_init(&content);
    while ((got = fread(chunk, 1, sizeof chunk, file)) > 0) sb_append_bytes(&content, chunk, got);
    fclose(file);
    if (content.failed) send_json_error(client, 500, "out of memory");
    else send_response(client, 200, content_type_for(path), content.data ? content.data : "", content.length);
    sb_free(&content);
}

/* ---- reading one request ---- */

/* Finds the header "name:" (any case) at the START of a header line and
 * copies its value (without leading spaces) into out. 1 found, 0 not.
 * FIX: the old Content-Length search looked anywhere in the header block,
 * so a header like "X-Note: content-length: 5" could fool it. */
static int header_value(const char *headers, const char *name, char *out, int out_size) {
    size_t name_length = strlen(name);
    const char *line = strstr(headers, "\r\n");          /* skip the request line */
    while (line != NULL) {
        line += 2;
        size_t i = 0;
        while (i < name_length && line[i] != '\0' && tolower((unsigned char)line[i]) == name[i]) i++;
        if (i == name_length && line[i] == ':') {
            const char *v = line + i + 1;
            while (*v == ' ' || *v == '\t') v++;
            int n = 0;
            while (v[n] != '\0' && v[n] != '\r' && v[n] != '\n' && n < out_size - 1) { out[n] = v[n]; n++; }
            out[n] = '\0';
            return 1;
        }
        line = strstr(line, "\r\n");
    }
    return 0;
}

static long content_length_of(const char *headers) {
    char value[32];
    if (!header_value(headers, "content-length", value, sizeof value)) return 0;
    char *end;
    long length = strtol(value, &end, 10);
    return end == value ? -1 : length;
}

/* Overwrite the request (it may hold a password) before freeing it. */
static void free_request(StrBuf *request) {
    if (request->data != NULL) platform_secure_zero(request->data, request->capacity);
    sb_free(request);
}

/* Reads headers AND body into *request. Returns 200 when complete, another
 * HTTP status for a bad request, or 0 if there is nothing to answer.
 *
 * IMPORTANT: *header_length is a NUMBER (an offset), never a pointer.
 * sb_append_bytes may realloc() the buffer to a new address, and a pointer
 * into the old buffer would then point at freed memory. */
static int read_request(socket_t client, StrBuf *request, long *header_length, long *body_length) {
    char chunk[8192];
    *header_length = -1;                         /* -1 = end of headers not seen yet */
    *body_length = 0;
    for (;;) {
        int got = 0;
        if (wait_readable(client, 3000) > 0) got = recv(client, chunk, sizeof chunk, 0);
        if (got <= 0) return *header_length < 0 ? 0 : 400;           /* client stopped early */
        sb_append_bytes(request, chunk, (size_t)got);
        if (request->failed || request->length > SERVER_MAX_REQUEST + 8192) return 413;

        if (*header_length < 0) {
            char *end = strstr(request->data, "\r\n\r\n");
            if (end == NULL) {
                if (request->length > 16384) return 400;             /* headers this long are not normal */
                continue;
            }
            *header_length = (long)(end - request->data);
            *end = '\0';                         /* request->data is now just the headers */
            *body_length = content_length_of(request->data);
            if (*body_length < 0 || *body_length > SERVER_MAX_REQUEST) return 413;
        }
        if ((long)request->length >= *header_length + 4 + *body_length) return 200;
    }
}

/* Collects what api.c needs to know about the request, then sends its answer. */
static void answer_api(socket_t client, App *app, const char *method, const char *path,
                       const char *headers, const char *body, const char *client_ip) {
    StrBuf response;
    ApiRequest api;
    ApiExtras extras;
    char cookie[1024] = "", requested_with[64] = "";
    int has_cookie = header_value(headers, "cookie", cookie, sizeof cookie);
    header_value(headers, "x-requested-with", requested_with, sizeof requested_with);
    memset(&api, 0, sizeof api);
    api.method = method;
    api.path = path;
    api.body = body;
    api.wall_now = platform_seconds();
    api.epoch_now = platform_local_epoch();
    api.client_ip = client_ip;
    api.cookie = has_cookie ? cookie : NULL;
    api.csrf_header = strcmp(requested_with, "AuthShield") == 0;
    sb_init(&response);
    int status = api_handle_request(app, &api, &response, &extras);
    if (response.failed) send_json_error(client, 500, "out of memory");
    else send_response_ex(client, status, "application/json", response.data ? response.data : "",
                          response.length, &extras);
    platform_secure_zero(cookie, sizeof cookie);
    platform_secure_zero(extras.set_cookie, sizeof extras.set_cookie);
    sb_free(&response);
}

static void handle_client(socket_t client, App *app, const char *frontend_dir, const char *client_ip) {
    StrBuf request;
    long header_length, body_length;
    char method[8] = "", path[256] = "";
    sb_init(&request);
    int status = read_request(client, &request, &header_length, &body_length);

    /* Request line: METHOD SP PATH SP VERSION */
    if (status == 200 && sscanf(request.data, "%7s %255s", method, path) != 2) status = 400;
    if (status == 200) {
        char *body = request.data + header_length + 4;
        body[body_length] = '\0';                /* inside the data we hold */
        if (strncmp(path, "/api/", 5) == 0) answer_api(client, app, method, path, request.data, body, client_ip);
        else if (strcmp(method, "GET") == 0) serve_file(client, frontend_dir, path);
        else send_json_error(client, 405, "method not allowed");
    } else if (status != 0) {
        send_json_error(client, status, status == 413 ? "request too large" : "bad or incomplete request");
    }
    free_request(&request);                      /* wiped first: it may hold a password */
}

int server_poll(App *app, const char *frontend_dir, int timeout_ms) {
    if (SOCKET_IS_INVALID(listener)) return -1;
    int ready = wait_readable(listener, timeout_ms);
    if (ready <= 0) return ready < 0 ? -1 : 0;
    struct sockaddr_in peer;
#ifdef _WIN32
    int peer_length = (int)sizeof peer;
#else
    socklen_t peer_length = sizeof peer;
#endif
    memset(&peer, 0, sizeof peer);
    socket_t client = accept(listener, (struct sockaddr *)&peer, &peer_length);
    if (SOCKET_IS_INVALID(client)) return -1;
    /* the peer's IPv4 address, byte by byte (works the same with Winsock) */
    unsigned long address = ntohl(peer.sin_addr.s_addr);
    char client_ip[EVENT_IP_MAX];
    snprintf(client_ip, sizeof client_ip, "%lu.%lu.%lu.%lu", (address >> 24) & 255UL, (address >> 16) & 255UL,
             (address >> 8) & 255UL, address & 255UL);
    handle_client(client, app, frontend_dir, client_ip);
    CLOSE_SOCKET(client);
    return 1;
}
