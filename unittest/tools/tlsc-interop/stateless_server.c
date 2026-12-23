/* --------------------------------------------------------------------------------------------- */
/* stateless_server.c                                                                            */
/* A TLS 1.3 server that asks every client for a cookie and keeps no state meanwhile             */
/* (RFC 9846 4.3.2), for run.sh: OpenSSL's SSL_stateless() with a new SSL object for each hello. */
/* (openssl s_server -stateless does not serve: with OpenSSL 4.0.4 it gives up when the client's */
/* change_cipher_spec comes before ClientHello2, on OpenSSL's own client too.)                   */
/*                                                                                               */
/*   stateless_server PORT CERT KEY GROUPS SUITES COOKIE_LEN                                     */
/*                                                                                               */
/* Takes one connection on 127.0.0.1, echoes what it reads, and exits. COOKIE_LEN is the         */
/* application's part of the cookie; OpenSSL adds its own (about 100 bytes).                     */
/* --------------------------------------------------------------------------------------------- */
#include <arpa/inet.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static size_t _cookieLen;

static int _Generate(SSL *ssl, unsigned char *cookie, size_t *len)
{
    (void)ssl;
    memset(cookie, 0x5a, _cookieLen);
    *len = _cookieLen;
    return 1;
}

static int _Verify(SSL *ssl, const unsigned char *cookie, size_t len)
{
    size_t i;

    (void)ssl;
    for (i = 0; i < len; i++) { if (cookie[i] != 0x5au) return 0; }
    return len == _cookieLen;
}

static int _Fail(const char *what)
{
    fprintf(stderr, "stateless_server: %s\n", what);
    ERR_print_errors_fp(stderr);
    return 1;
}

int main(int argc, char **argv)
{
    SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
    struct sockaddr_in addr;
    SSL *ssl = NULL;
    char buf[4096];
    int one = 1;
    int hellos = 0;
    int listener;
    int fd;
    int r = 0;
    int i;

    if ((argc != 7) || (ctx == NULL)) return _Fail("usage");
    _cookieLen = (size_t)atoi(argv[6]);
    if ((SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION) != 1) ||
        (SSL_CTX_use_certificate_chain_file(ctx, argv[2]) != 1) ||
        (SSL_CTX_use_PrivateKey_file(ctx, argv[3], SSL_FILETYPE_PEM) != 1) ||
        (SSL_CTX_set1_groups_list(ctx, argv[4]) != 1) ||
        (SSL_CTX_set_ciphersuites(ctx, argv[5]) != 1))
    { return _Fail("configuration"); }
    SSL_CTX_set_stateless_cookie_generate_cb(ctx, _Generate);
    SSL_CTX_set_stateless_cookie_verify_cb(ctx, _Verify);

    listener = socket(AF_INET, SOCK_STREAM, 0);
    (void)setsockopt(listener, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons((uint16_t)atoi(argv[1]));
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if ((bind(listener, (struct sockaddr *)&addr, sizeof(addr)) != 0) ||
        (listen(listener, 1) != 0))
    { return _Fail("listen"); }
    (void)alarm(30);
    fd = accept(listener, NULL, NULL);
    if (fd < 0) return _Fail("accept");

    /* 0: cookie asked for; -1 with no error queued: a change_cipher_spec skipped; 1: cookie good */
    for (i = 0; (i < 6) && (r != 1); i++)
    {
        SSL_free(ssl);
        ssl = SSL_new(ctx);
        SSL_set_fd(ssl, fd);
        r = SSL_stateless(ssl);
        if ((r < 0) && (ERR_peek_error() != 0)) return _Fail("hello");
        if (r == 0) hellos++;
    }
    if ((r != 1) || (hellos != 1)) return _Fail("no good cookie after one request for it");
    if (SSL_accept(ssl) != 1) return _Fail("handshake");
    while ((r = SSL_read(ssl, buf, sizeof(buf))) > 0) { (void)SSL_write(ssl, buf, r); }
    (void)SSL_shutdown(ssl);
    SSL_free(ssl);
    SSL_CTX_free(ctx);
    (void)close(fd);
    (void)close(listener);
    return 0;
}
