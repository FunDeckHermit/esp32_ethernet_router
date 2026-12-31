/**
 * @file ssh_transport.c
 * @brief Minimal SSH-2 server transport layer: version exchange, curve25519
 *        key exchange, ecdsa-sha2-nistp256 host key, AES-GCM packet protection.
 *
 * Deliberately small: cryptographic operations use the PSA Crypto API.
 */

#include <string.h>
#include <errno.h>
#include <sys/socket.h>

#include "freertos/FreeRTOS.h"
#include "esp_log.h"
#include "esp_random.h"
#include "esp_timer.h"
#include "nvs.h"
#include "lwip/sockets.h"

#include "psa/crypto.h"

#include "ssh_transport.h"
#include "router_config.h"

#ifndef MSG_NOSIGNAL
#define MSG_NOSIGNAL 0
#endif

static const char *TAG = "ssh";

/* Generic on purpose: don't advertise the device to scanners */
#define SSH_VERSION_STR     "SSH-2.0-SSH"
#define SSH_HOSTKEY_NVS_KEY "rc_hostkey"

#define SSH_RX_BUF_SIZE     4608    /* largest accepted packet (client KEXINIT ~2 KB) */
#define SSH_TX_BUF_SIZE     (SSH_MAX_DATA_CHUNK + 512)
#define SSH_TX_OVERHEAD     (4 + 1 + 19 + 16)   /* length, padlen, max pad, tag */
#define SSH_PACKET_TIMEOUT_US (30LL * 1000000)  /* finishing a started packet */
#define SSH_MAX_VERSION_LINES 16
#define SSH_KEXINIT_MAX     320
#define SSH_MAX_PREAUTH_REKEYS 1

/* Algorithm names */
static const char ALG_KEX[]     = "curve25519-sha256";
static const char ALG_KEX_OLD[] = "curve25519-sha256@libssh.org";
static const char ALG_STRICT_C[] = "kex-strict-c-v00@openssh.com";
static const char ALG_HOSTKEY[] = "ecdsa-sha2-nistp256";
static const char ALG_CURVE[]   = "nistp256";
static const char ALG_AES128[]  = "aes128-gcm@openssh.com";
static const char ALG_AES256[]  = "aes256-gcm@openssh.com";

static const char LIST_KEX[]     = "curve25519-sha256,curve25519-sha256@libssh.org,kex-strict-s-v00@openssh.com";
static const char LIST_CIPHERS[] = "aes128-gcm@openssh.com,aes256-gcm@openssh.com";
static const char LIST_MACS[]    = "hmac-sha2-256";   /* ignored with AEAD ciphers */
static const char LIST_COMP[]    = "none";

/* ---- Host key ---- */

static bool s_hk_loaded;
static uint8_t s_hk_priv[32];
static uint8_t s_hk_pub[65];     /* uncompressed point 04 || X || Y */

/* ---- Connection ---- */

typedef struct {
    psa_key_id_t key_id;
    uint8_t iv[12];
    bool active;
} ssh_dir_t;

struct ssh_conn {
    int fd;
    ssh_abort_fn abort_fn;

    uint8_t *rx;
    uint8_t *tx;
    ssh_out_t out;
    uint32_t rx_seq;
    uint32_t tx_seq;
    ssh_dir_t rxd;
    ssh_dir_t txd;

    char v_c[256];               /* client version string (without CRLF) */
    uint8_t kexinit_s[SSH_KEXINIT_MAX];
    size_t kexinit_s_len;
    bool kexinit_sent;           /* our KEXINIT for the current exchange is out */
    bool strict;                 /* strict kex negotiated (Terrapin mitigation) */
    bool have_session_id;
    uint8_t session_id[32];
    bool authenticated;          /* set by the auth layer: lifts the rekey limit */
    uint8_t preauth_rekeys;
};

/* ---- Small helpers ---- */

static inline void put32(uint8_t *p, uint32_t v)
{
    p[0] = v >> 24; p[1] = v >> 16; p[2] = v >> 8; p[3] = v;
}

static inline uint32_t get32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}

static void iv_increment(uint8_t iv[12])
{
    /* RFC 5647: the last 8 bytes are a big-endian invocation counter */
    for (int i = 11; i >= 4; i--) {
        if (++iv[i] != 0) break;
    }
}

static void secure_zeroize(void *data, size_t len)
{
    volatile uint8_t *p = data;
    while (len--) *p++ = 0;
}

static psa_status_t sha256(const void *data, size_t len, uint8_t out[32])
{
    size_t out_len = 0;
    psa_status_t status = psa_crypto_init();
    if (status == PSA_SUCCESS) {
        status = psa_hash_compute(PSA_ALG_SHA_256, data, len, out, 32, &out_len);
    }
    return status == PSA_SUCCESS && out_len == 32 ? PSA_SUCCESS : PSA_ERROR_GENERIC_ERROR;
}

static psa_status_t hash_string(psa_hash_operation_t *operation, const void *data, size_t len)
{
    uint8_t encoded_len[4];
    put32(encoded_len, (uint32_t)len);
    psa_status_t status = psa_hash_update(operation, encoded_len, sizeof(encoded_len));
    if (status == PSA_SUCCESS) {
        status = psa_hash_update(operation, data, len);
    }
    return status;
}

/* ---- Builder / reader ---- */

uint8_t *ssh_put_reserve(ssh_out_t *o, size_t n)
{
    if (o->err || o->len + n > o->cap) {
        o->err = true;
        return NULL;
    }
    uint8_t *p = o->p + o->len;
    o->len += n;
    return p;
}

void ssh_put_u8(ssh_out_t *o, uint8_t v)
{
    uint8_t *p = ssh_put_reserve(o, 1);
    if (p) *p = v;
}

void ssh_put_u32(ssh_out_t *o, uint32_t v)
{
    uint8_t *p = ssh_put_reserve(o, 4);
    if (p) put32(p, v);
}

void ssh_put_string(ssh_out_t *o, const void *data, size_t len)
{
    uint8_t *p = ssh_put_reserve(o, 4 + len);
    if (p) {
        put32(p, (uint32_t)len);
        if (len) memcpy(p + 4, data, len);
    }
}

void ssh_put_cstr(ssh_out_t *o, const char *s)
{
    ssh_put_string(o, s, strlen(s));
}

/* mpint from an unsigned big-endian byte string */
static void put_mpint(ssh_out_t *o, const uint8_t *be, size_t len)
{
    while (len > 0 && be[0] == 0) { be++; len--; }
    bool pad = (len > 0 && (be[0] & 0x80));
    uint8_t *p = ssh_put_reserve(o, 4 + pad + len);
    if (p) {
        put32(p, (uint32_t)(len + pad));
        if (pad) p[4] = 0;
        memcpy(p + 4 + pad, be, len);
    }
}

void ssh_in_init(ssh_in_t *in, uint8_t *p, size_t len)
{
    in->p = p;
    in->len = len;
    in->pos = 0;
    in->err = false;
}

uint8_t ssh_get_u8(ssh_in_t *in)
{
    if (in->err || in->pos + 1 > in->len) { in->err = true; return 0; }
    return in->p[in->pos++];
}

uint32_t ssh_get_u32(ssh_in_t *in)
{
    if (in->err || in->pos + 4 > in->len) { in->err = true; return 0; }
    uint32_t v = get32(in->p + in->pos);
    in->pos += 4;
    return v;
}

bool ssh_get_bool(ssh_in_t *in)
{
    return ssh_get_u8(in) != 0;
}

uint8_t *ssh_get_string(ssh_in_t *in, size_t *len)
{
    uint32_t n = ssh_get_u32(in);
    if (in->err || n > in->len - in->pos) { in->err = true; *len = 0; return NULL; }
    uint8_t *p = in->p + in->pos;
    in->pos += n;
    *len = n;
    return p;
}

bool ssh_get_string_eq(ssh_in_t *in, const char *s)
{
    size_t len;
    const uint8_t *p = ssh_get_string(in, &len);
    return p && len == strlen(s) && memcmp(p, s, len) == 0;
}

/* Is `name` an element of the comma-separated name-list? */
static bool namelist_has(const uint8_t *list, size_t len, const char *name)
{
    size_t nlen = strlen(name);
    size_t i = 0;
    while (i < len) {
        size_t j = i;
        while (j < len && list[j] != ',') j++;
        if (j - i == nlen && memcmp(list + i, name, nlen) == 0) return true;
        i = j + 1;
    }
    return false;
}

/* First entry of the client's list that is in `cands`; returns its index or -1.
 * *first_match tells whether it was the client's first entry (kex guess check). */
static int namelist_choose(const uint8_t *list, size_t len, const char *const *cands,
                           int ncands, bool *first_match)
{
    size_t i = 0;
    bool first = true;
    while (i < len) {
        size_t j = i;
        while (j < len && list[j] != ',') j++;
        for (int k = 0; k < ncands; k++) {
            if (j - i == strlen(cands[k]) && memcmp(list + i, cands[k], j - i) == 0) {
                if (first_match) *first_match = first;
                return k;
            }
        }
        first = false;
        i = j + 1;
    }
    return -1;
}

/* ---- Host key ---- */

/* Host key public blob: string "ecdsa-sha2-nistp256", string "nistp256", string Q */
static void put_hostkey_blob(ssh_out_t *o)
{
    ssh_put_u32(o, 4 + 19 + 4 + 8 + 4 + 65);
    ssh_put_cstr(o, ALG_HOSTKEY);
    ssh_put_cstr(o, ALG_CURVE);
    ssh_put_string(o, s_hk_pub, sizeof(s_hk_pub));
}

static int hostkey_derive_pub(uint8_t priv[32], uint8_t pub[65], bool generate)
{
    psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
    psa_key_id_t key_id = PSA_KEY_ID_NULL;
    size_t written = 0;
    psa_status_t status = psa_crypto_init();

    psa_set_key_type(&attributes, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1));
    psa_set_key_bits(&attributes, 256);
    psa_set_key_usage_flags(&attributes, PSA_KEY_USAGE_EXPORT | PSA_KEY_USAGE_SIGN_HASH);
    psa_set_key_algorithm(&attributes, PSA_ALG_ECDSA(PSA_ALG_SHA_256));
    if (status == PSA_SUCCESS) {
        status = generate ? psa_generate_key(&attributes, &key_id)
                          : psa_import_key(&attributes, priv, 32, &key_id);
    }
    if (status == PSA_SUCCESS && generate) {
        status = psa_export_key(key_id, priv, 32, &written);
        if (status == PSA_SUCCESS && written != 32) status = PSA_ERROR_GENERIC_ERROR;
    }
    if (status == PSA_SUCCESS) {
        status = psa_export_public_key(key_id, pub, 65, &written);
        if (status == PSA_SUCCESS && written != 65) status = PSA_ERROR_GENERIC_ERROR;
    }
    if (key_id != PSA_KEY_ID_NULL) {
        psa_status_t destroy_status = psa_destroy_key(key_id);
        if (status == PSA_SUCCESS && destroy_status != PSA_SUCCESS) status = destroy_status;
    }
    psa_reset_key_attributes(&attributes);
    return status;
}

esp_err_t ssh_hostkey_init(void)
{
    if (s_hk_loaded) return ESP_OK;

    nvs_handle_t nvs;
    esp_err_t err = nvs_open(PARAM_NAMESPACE, NVS_READWRITE, &nvs);
    if (err != ESP_OK) return err;

    size_t len = sizeof(s_hk_priv);
    err = nvs_get_blob(nvs, SSH_HOSTKEY_NVS_KEY, s_hk_priv, &len);
    if (err == ESP_OK && len == sizeof(s_hk_priv) &&
        hostkey_derive_pub(s_hk_priv, s_hk_pub, false) == 0) {
        s_hk_loaded = true;
    } else {
        ESP_LOGI(TAG, "Generating SSH host key");
        if (hostkey_derive_pub(s_hk_priv, s_hk_pub, true) == 0 &&
            nvs_set_blob(nvs, SSH_HOSTKEY_NVS_KEY, s_hk_priv, sizeof(s_hk_priv)) == ESP_OK &&
            nvs_commit(nvs) == ESP_OK) {
            s_hk_loaded = true;
        }
    }
    nvs_close(nvs);

    if (!s_hk_loaded) {
        secure_zeroize(s_hk_priv, sizeof(s_hk_priv));
        ESP_LOGE(TAG, "SSH host key unavailable");
        return ESP_FAIL;
    }
    return ESP_OK;
}

void ssh_hostkey_fingerprint(char *out, size_t out_len)
{
    if (!s_hk_loaded) {
        snprintf(out, out_len, "(none)");
        return;
    }
    uint8_t blob[4 + 19 + 4 + 8 + 4 + 65 + 4];
    ssh_out_t o = { .p = blob, .len = 0, .cap = sizeof(blob) };
    put_hostkey_blob(&o);

    uint8_t hash[32];
    if (sha256(blob + 4, o.len - 4, hash) != PSA_SUCCESS) {
        snprintf(out, out_len, "(error)");
        return;
    }
    static const char alphabet[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    unsigned char b64[48];
    size_t olen = 0;
    for (size_t i = 0; i < sizeof(hash); i += 3) {
        uint32_t block = (uint32_t)hash[i] << 16;
        size_t remaining = sizeof(hash) - i;
        if (remaining > 1) block |= (uint32_t)hash[i + 1] << 8;
        if (remaining > 2) block |= hash[i + 2];
        b64[olen++] = alphabet[(block >> 18) & 0x3f];
        b64[olen++] = alphabet[(block >> 12) & 0x3f];
        b64[olen++] = remaining > 1 ? alphabet[(block >> 6) & 0x3f] : '=';
        b64[olen++] = remaining > 2 ? alphabet[block & 0x3f] : '=';
    }
    while (olen > 0 && b64[olen - 1] == '=') olen--;   /* OpenSSH omits padding */
    b64[olen] = '\0';
    snprintf(out, out_len, "SHA256:%s", (char *)b64);
}

/* ---- Socket I/O ---- */

static int read_exact(ssh_conn_t *c, uint8_t *buf, size_t n, int64_t deadline_us)
{
    size_t got = 0;
    while (got < n) {
        if (c->abort_fn && c->abort_fn()) return SSH_ERR_ABORT;
        if (deadline_us && esp_timer_get_time() > deadline_us) return SSH_ERR_TIMEOUT;

        ssize_t r = recv(c->fd, buf + got, n - got, 0);
        if (r < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) continue;
            return SSH_ERR_CLOSED;
        }
        if (r == 0) return SSH_ERR_CLOSED;
        got += r;
    }
    return 0;
}

static int send_all(ssh_conn_t *c, const uint8_t *buf, size_t n)
{
    while (n > 0) {
        ssize_t r = send(c->fd, buf, n, MSG_NOSIGNAL);
        if (r < 0) {
            if (errno == EINTR) continue;
            return SSH_ERR_CLOSED;
        }
        buf += r;
        n -= r;
    }
    return 0;
}

/* ---- Packet layer ---- */

ssh_out_t *ssh_out_begin(ssh_conn_t *c, uint8_t type)
{
    c->out.p = c->tx + 5;
    c->out.len = 0;
    c->out.cap = SSH_TX_BUF_SIZE - SSH_TX_OVERHEAD;
    c->out.err = false;
    ssh_put_u8(&c->out, type);
    return &c->out;
}

esp_err_t ssh_out_send(ssh_conn_t *c)
{
    if (c->out.err) {
        ESP_LOGE(TAG, "Outgoing packet too large");
        return ESP_ERR_INVALID_SIZE;
    }
    size_t plen = c->out.len;
    size_t blk = c->txd.active ? 16 : 8;
    /* With AES-GCM the 4-byte length is AAD and not part of the block alignment */
    size_t base = c->txd.active ? (1 + plen) : (4 + 1 + plen);
    size_t pad = blk - (base % blk);
    if (pad < 4) pad += blk;

    uint32_t packet_len = (uint32_t)(1 + plen + pad);
    uint8_t *t = c->tx;
    put32(t, packet_len);
    t[4] = (uint8_t)pad;
    esp_fill_random(t + 5 + plen, pad);

    size_t total = 4 + packet_len;
    if (c->txd.active) {
        size_t encrypted_len = 0;
        psa_status_t status = psa_aead_encrypt(c->txd.key_id, PSA_ALG_GCM,
                                               c->txd.iv, sizeof(c->txd.iv),
                                               t, 4, t + 4, packet_len,
                                               t + 4, packet_len + 16, &encrypted_len);
        if (status != PSA_SUCCESS || encrypted_len != packet_len + 16) {
            return ESP_FAIL;
        }
        iv_increment(c->txd.iv);
        total = 4 + encrypted_len;
    }
    c->tx_seq++;
    return send_all(c, t, total) == 0 ? ESP_OK : ESP_FAIL;
}

/* Read one packet. deadline_us = 0: wait forever for its first byte. */
static int read_packet(ssh_conn_t *c, uint8_t **payload, int64_t deadline_us)
{
    uint8_t *b = c->rx;
    int r = read_exact(c, b, 4, deadline_us);
    if (r < 0) return r;

    uint32_t plen = get32(b);
    size_t tag = c->rxd.active ? 16 : 0;
    /* Bound plen before doing arithmetic on it: size_t is 32 bits here, so
     * "plen + 4 + tag > size" wraps for plen near UINT32_MAX and let a
     * 4 GB read into the rx buffer through (pre-auth heap overflow). */
    if (plen < 8 || plen > SSH_RX_BUF_SIZE - 4 - tag) {
        ESP_LOGW(TAG, "Bad packet length %lu", (unsigned long)plen);
        return SSH_ERR_PROTO;
    }
    bool aligned = c->rxd.active ? (plen % 16 == 0) : ((plen + 4) % 8 == 0);
    if (!aligned) {
        ESP_LOGW(TAG, "Bad packet length %lu", (unsigned long)plen);
        return SSH_ERR_PROTO;
    }

    r = read_exact(c, b + 4, plen + tag, esp_timer_get_time() + SSH_PACKET_TIMEOUT_US);
    if (r < 0) return r == SSH_ERR_TIMEOUT ? SSH_ERR_CLOSED : r;

    if (c->rxd.active) {
        size_t decrypted_len = 0;
        if (psa_aead_decrypt(c->rxd.key_id, PSA_ALG_GCM,
                             c->rxd.iv, sizeof(c->rxd.iv),
                             b, 4, b + 4, plen + tag, b + 4, plen,
                             &decrypted_len) != PSA_SUCCESS || decrypted_len != plen) {
            ESP_LOGW(TAG, "Packet authentication failed");
            return SSH_ERR_PROTO;
        }
        iv_increment(c->rxd.iv);
    }

    uint8_t padlen = b[4];
    if (padlen < 4 || (uint32_t)padlen + 2 > plen) return SSH_ERR_PROTO;
    c->rx_seq++;
    *payload = b + 5;
    return (int)(plen - padlen - 1);
}

esp_err_t ssh_send_unimplemented(ssh_conn_t *c)
{
    ssh_out_t *o = ssh_out_begin(c, SSH_MSG_UNIMPLEMENTED);
    ssh_put_u32(o, c->rx_seq - 1);
    return ssh_out_send(c);
}

void ssh_send_disconnect(ssh_conn_t *c, uint32_t reason, const char *msg)
{
    ssh_out_t *o = ssh_out_begin(c, SSH_MSG_DISCONNECT);
    ssh_put_u32(o, reason);
    ssh_put_cstr(o, msg);
    ssh_put_cstr(o, "");
    ssh_out_send(c);
}

/* ---- Key exchange ---- */

static esp_err_t send_kexinit(ssh_conn_t *c)
{
    ssh_out_t *o = ssh_out_begin(c, SSH_MSG_KEXINIT);
    uint8_t *cookie = ssh_put_reserve(o, 16);
    if (cookie) esp_fill_random(cookie, 16);
    ssh_put_cstr(o, LIST_KEX);
    ssh_put_cstr(o, ALG_HOSTKEY);
    ssh_put_cstr(o, LIST_CIPHERS);
    ssh_put_cstr(o, LIST_CIPHERS);
    ssh_put_cstr(o, LIST_MACS);
    ssh_put_cstr(o, LIST_MACS);
    ssh_put_cstr(o, LIST_COMP);
    ssh_put_cstr(o, LIST_COMP);
    ssh_put_cstr(o, "");
    ssh_put_cstr(o, "");
    ssh_put_u8(o, 0);       /* first_kex_packet_follows */
    ssh_put_u32(o, 0);      /* reserved */
    if (o->err || o->len > sizeof(c->kexinit_s)) return ESP_FAIL;
    memcpy(c->kexinit_s, o->p, o->len);
    c->kexinit_s_len = o->len;
    c->kexinit_sent = true;
    return ssh_out_send(c);
}

/* Key derivation (RFC 4253 7.2): HASH(K || H || letter || session_id) */
static psa_status_t derive_key(const uint8_t *k_mpint, size_t k_len, const uint8_t h[32],
                               char letter, const uint8_t sid[32], uint8_t out[32])
{
    uint8_t input[4 + 33 + 32 + 1 + 32];
    if (k_len > 4 + 33) return PSA_ERROR_INVALID_ARGUMENT;
    memcpy(input, k_mpint, k_len);
    memcpy(input + k_len, h, 32);
    input[k_len + 32] = (uint8_t)letter;
    memcpy(input + k_len + 33, sid, 32);
    psa_status_t status = sha256(input, k_len + 65, out);
    secure_zeroize(input, sizeof(input));
    return status;
}

static int set_keys(ssh_dir_t *d, const uint8_t *k_mpint, size_t k_len, const uint8_t h[32],
                    const uint8_t sid[32], char iv_letter, char key_letter, unsigned key_bits)
{
    uint8_t buf[32];
    psa_status_t status = derive_key(k_mpint, k_len, h, iv_letter, sid, buf);
    if (status != PSA_SUCCESS) return status;
    memcpy(d->iv, buf, 12);
    status = derive_key(k_mpint, k_len, h, key_letter, sid, buf);
    if (status != PSA_SUCCESS) {
        secure_zeroize(buf, sizeof(buf));
        return status;
    }
    if (d->key_id != PSA_KEY_ID_NULL) {
        status = psa_destroy_key(d->key_id);
        if (status != PSA_SUCCESS) {
            secure_zeroize(buf, sizeof(buf));
            return status;
        }
        d->key_id = PSA_KEY_ID_NULL;
    }
    psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_type(&attributes, PSA_KEY_TYPE_AES);
    psa_set_key_bits(&attributes, key_bits);
    psa_set_key_usage_flags(&attributes, PSA_KEY_USAGE_ENCRYPT | PSA_KEY_USAGE_DECRYPT);
    psa_set_key_algorithm(&attributes, PSA_ALG_GCM);
    status = psa_import_key(&attributes, buf, key_bits / 8, &d->key_id);
    psa_reset_key_attributes(&attributes);
    secure_zeroize(buf, sizeof(buf));
    d->active = status == PSA_SUCCESS;
    return status;
}

/* Wait for the next key-exchange packet of the given type. */
static int kex_wait(ssh_conn_t *c, uint8_t want, uint8_t **p, int64_t deadline, bool *skip_one)
{
    for (;;) {
        int n = read_packet(c, p, deadline);
        if (n < 0) return n;
        uint8_t type = (*p)[0];
        if (skip_one && *skip_one) {      /* wrong first_kex_packet_follows guess */
            *skip_one = false;
            continue;
        }
        if (type == want) return n;
        /* Strict kex forbids anything else during the initial exchange */
        if (!c->strict && (type == SSH_MSG_IGNORE || type == SSH_MSG_DEBUG)) continue;
        if (type == SSH_MSG_DISCONNECT) return SSH_ERR_CLOSED;
        ESP_LOGW(TAG, "Unexpected message %u during key exchange", type);
        return SSH_ERR_PROTO;
    }
}

/* Run a key exchange; `ci` / `ci_len` is the client's KEXINIT payload, which
 * lives in the rx buffer and is consumed (hashed) before anything else is read. */
static esp_err_t do_kex(ssh_conn_t *c, uint8_t *ci, size_t ci_len, int64_t deadline)
{
    static const char *const kex_algs[] = { ALG_KEX, ALG_KEX_OLD };
    static const char *const ciphers[] = { ALG_AES128, ALG_AES256 };
    const char *fail = "no matching algorithm";
    bool initial = !c->have_session_id;
    bool skip_guess = false;
    int ret = -1;
    uint8_t hval[32], buf[32], q_s[32], q_c[32], k[32] = {0};
    uint8_t k_mpint[4 + 33], signature[64];
    size_t k_mpint_len = 0, signature_len = 0;
    psa_hash_operation_t exchange_hash = PSA_HASH_OPERATION_INIT;
    psa_key_attributes_t ephemeral_attributes = PSA_KEY_ATTRIBUTES_INIT;
    psa_key_attributes_t signing_attributes = PSA_KEY_ATTRIBUTES_INIT;
    psa_key_id_t ephemeral_key = PSA_KEY_ID_NULL;
    psa_key_id_t signing_key = PSA_KEY_ID_NULL;
    size_t public_len = 0, shared_len = 0;
    psa_status_t status = PSA_SUCCESS;
    bool hash_active = false;

    if (!c->kexinit_sent && send_kexinit(c) != ESP_OK) return ESP_FAIL;

    /* --- Negotiate from the client's KEXINIT --- */
    ssh_in_t in;
    ssh_in_init(&in, ci, ci_len);
    ssh_get_u8(&in);
    in.pos += 16;                                  /* cookie */
    size_t l_kex, l_hk, l_ecs, l_esc, l_mcs, l_msc, l_ccs, l_csc, l1, l2;
    uint8_t *kex = ssh_get_string(&in, &l_kex);
    uint8_t *hk  = ssh_get_string(&in, &l_hk);
    uint8_t *ecs = ssh_get_string(&in, &l_ecs);
    uint8_t *esc = ssh_get_string(&in, &l_esc);
    ssh_get_string(&in, &l_mcs);
    ssh_get_string(&in, &l_msc);
    uint8_t *ccs = ssh_get_string(&in, &l_ccs);
    uint8_t *csc = ssh_get_string(&in, &l_csc);
    ssh_get_string(&in, &l1);
    ssh_get_string(&in, &l2);
    bool guess_follows = ssh_get_bool(&in);
    if (in.err) {
        ssh_send_disconnect(c, SSH_DISCONNECT_PROTOCOL_ERROR, "bad KEXINIT");
        return ESP_FAIL;
    }

    bool kex_first = false;
    int kex_idx = namelist_choose(kex, l_kex, kex_algs, 2, &kex_first);
    bool hk_first = false;
    static const char *const hk_algs[] = { ALG_HOSTKEY };
    int hk_idx = namelist_choose(hk, l_hk, hk_algs, 1, &hk_first);
    int c2s = namelist_choose(ecs, l_ecs, ciphers, 2, NULL);
    int s2c = namelist_choose(esc, l_esc, ciphers, 2, NULL);
    if (kex_idx < 0 || hk_idx < 0 || c2s < 0 || s2c < 0 ||
        !namelist_has(ccs, l_ccs, "none") || !namelist_has(csc, l_csc, "none")) {
        ESP_LOGW(TAG, "Key exchange failed: %s", fail);
        ssh_send_disconnect(c, SSH_DISCONNECT_KEY_EXCHANGE_FAILED, fail);
        return ESP_FAIL;
    }
    if (initial) c->strict = namelist_has(kex, l_kex, ALG_STRICT_C);
    skip_guess = guess_follows && !(kex_first && hk_first);

    /* --- Exchange hash, part 1: V_C, V_S, I_C, I_S --- */
    status = psa_crypto_init();
    if (status == PSA_SUCCESS) status = psa_hash_setup(&exchange_hash, PSA_ALG_SHA_256);
    hash_active = status == PSA_SUCCESS;
    if (status == PSA_SUCCESS) status = hash_string(&exchange_hash, c->v_c, strlen(c->v_c));
    if (status == PSA_SUCCESS) {
        status = hash_string(&exchange_hash, SSH_VERSION_STR, sizeof(SSH_VERSION_STR) - 1);
    }
    if (status == PSA_SUCCESS) status = hash_string(&exchange_hash, ci, ci_len);
    if (status == PSA_SUCCESS) {
        status = hash_string(&exchange_hash, c->kexinit_s, c->kexinit_s_len);
    }
    if (status != PSA_SUCCESS) {
        fail = "exchange hash setup failed";
        goto out;
    }

    uint8_t *p;
    int n = kex_wait(c, SSH_MSG_KEX_ECDH_INIT, &p, deadline, &skip_guess);
    if (n < 0) goto out;
    ssh_in_init(&in, p, n);
    ssh_get_u8(&in);
    size_t qlen;
    uint8_t *qc = ssh_get_string(&in, &qlen);
    if (in.err || qlen != 32) {
        fail = "bad ECDH_INIT";
        goto out;
    }
    memcpy(q_c, qc, 32);

    fail = "key agreement failed";
    psa_set_key_type(&ephemeral_attributes,
                     PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_MONTGOMERY));
    psa_set_key_bits(&ephemeral_attributes, 255);
    psa_set_key_usage_flags(&ephemeral_attributes, PSA_KEY_USAGE_EXPORT | PSA_KEY_USAGE_DERIVE);
    psa_set_key_algorithm(&ephemeral_attributes, PSA_ALG_ECDH);
    status = psa_crypto_init();
    if (status == PSA_SUCCESS) {
        status = psa_generate_key(&ephemeral_attributes, &ephemeral_key);
    }
    if (status == PSA_SUCCESS) {
        status = psa_export_public_key(ephemeral_key, q_s, sizeof(q_s), &public_len);
    }
    if (status == PSA_SUCCESS && public_len == sizeof(q_s)) {
        status = psa_raw_key_agreement(PSA_ALG_ECDH, ephemeral_key, q_c, sizeof(q_c),
                                       k, sizeof(k), &shared_len);
    }
    if (status != PSA_SUCCESS || public_len != sizeof(q_s) || shared_len != sizeof(k)) {
        goto out;
    }
    {
        uint8_t acc = 0;
        for (int i = 0; i < 32; i++) acc |= k[i];
        if (acc == 0) goto out;               /* low-order point */
    }

    /* RFC 8731: the X25519 output bytes are K, read as a big-endian integer */
    {
        ssh_out_t ko = { .p = k_mpint, .len = 0, .cap = sizeof(k_mpint) };
        put_mpint(&ko, k, 32);
        k_mpint_len = ko.len;
    }

    /* --- Exchange hash, part 2: K_S, Q_C, Q_S, K --- */
    uint8_t blob[4 + 104];
    ssh_out_t bo = { .p = blob, .len = 0, .cap = sizeof(blob) };
    put_hostkey_blob(&bo);
    status = psa_hash_update(&exchange_hash, blob, bo.len);
    if (status == PSA_SUCCESS) status = hash_string(&exchange_hash, q_c, sizeof(q_c));
    if (status == PSA_SUCCESS) status = hash_string(&exchange_hash, q_s, sizeof(q_s));
    if (status == PSA_SUCCESS) {
        status = psa_hash_update(&exchange_hash, k_mpint, k_mpint_len);
    }
    if (status == PSA_SUCCESS) {
        size_t hash_len = 0;
        status = psa_hash_finish(&exchange_hash, hval, sizeof(hval), &hash_len);
        hash_active = status != PSA_SUCCESS;
        if (status == PSA_SUCCESS && hash_len != sizeof(hval)) {
            status = PSA_ERROR_GENERIC_ERROR;
        }
    }
    if (status != PSA_SUCCESS) {
        fail = "exchange hash failed";
        goto out;
    }

    if (initial) {
        memcpy(c->session_id, hval, 32);
        c->have_session_id = true;
    }

    /* --- Sign H with the host key (ECDSA over SHA-256(H)) --- */
    fail = "host key signature failed";
    psa_set_key_type(&signing_attributes,
                     PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1));
    psa_set_key_bits(&signing_attributes, 256);
    psa_set_key_usage_flags(&signing_attributes, PSA_KEY_USAGE_SIGN_HASH);
    psa_set_key_algorithm(&signing_attributes, PSA_ALG_ECDSA(PSA_ALG_SHA_256));
    if (sha256(hval, sizeof(hval), buf) != PSA_SUCCESS ||
        psa_import_key(&signing_attributes, s_hk_priv, sizeof(s_hk_priv),
                       &signing_key) != PSA_SUCCESS ||
        psa_sign_hash(signing_key, PSA_ALG_ECDSA(PSA_ALG_SHA_256), buf, sizeof(buf),
                      signature, sizeof(signature), &signature_len) != PSA_SUCCESS ||
        signature_len != sizeof(signature)) {
        goto out;
    }
    psa_destroy_key(signing_key);
    signing_key = PSA_KEY_ID_NULL;

    /* --- KEX_ECDH_REPLY: K_S, Q_S, signature --- */
    {
        ssh_out_t *o = ssh_out_begin(c, SSH_MSG_KEX_ECDH_REPLY);
        put_hostkey_blob(o);
        ssh_put_string(o, q_s, 32);
        uint8_t *sig_len = ssh_put_reserve(o, 4);
        size_t sig_start = o->len;
        ssh_put_cstr(o, ALG_HOSTKEY);
        uint8_t *inner_len = ssh_put_reserve(o, 4);
        size_t inner_start = o->len;
        put_mpint(o, signature, 32);
        put_mpint(o, signature + 32, 32);
        if (o->err) goto out;
        put32(inner_len, (uint32_t)(o->len - inner_start));
        put32(sig_len, (uint32_t)(o->len - sig_start));
        if (ssh_out_send(c) != ESP_OK) goto out;
    }

    ssh_out_begin(c, SSH_MSG_NEWKEYS);
    if (ssh_out_send(c) != ESP_OK) goto out;
    if (c->strict) c->tx_seq = 0;
    if (set_keys(&c->txd, k_mpint, k_mpint_len, hval, c->session_id, 'B', 'D',
                 s2c == 1 ? 256 : 128) != 0) {
        goto out;
    }

    fail = "NEWKEYS expected";
    n = kex_wait(c, SSH_MSG_NEWKEYS, &p, deadline, NULL);
    if (n < 0) goto out;
    if (c->strict) c->rx_seq = 0;
    if (set_keys(&c->rxd, k_mpint, k_mpint_len, hval, c->session_id, 'A', 'C',
                 c2s == 1 ? 256 : 128) != 0) {
        goto out;
    }

    c->kexinit_sent = false;
    ret = 0;

out:
    if (ret != 0) {
        ESP_LOGW(TAG, "Key exchange failed: %s", fail);
        ssh_send_disconnect(c, SSH_DISCONNECT_KEY_EXCHANGE_FAILED, fail);
    }
    if (signing_key != PSA_KEY_ID_NULL) psa_destroy_key(signing_key);
    if (ephemeral_key != PSA_KEY_ID_NULL) psa_destroy_key(ephemeral_key);
    if (hash_active) psa_hash_abort(&exchange_hash);
    psa_reset_key_attributes(&signing_attributes);
    psa_reset_key_attributes(&ephemeral_attributes);
    secure_zeroize(k, sizeof(k));
    secure_zeroize(k_mpint, sizeof(k_mpint));
    secure_zeroize(signature, sizeof(signature));
    secure_zeroize(hval, sizeof(hval));
    return ret == 0 ? ESP_OK : ESP_FAIL;
}

/* ---- Public connection API ---- */

ssh_conn_t *ssh_conn_new(int fd, ssh_abort_fn abort_fn)
{
    if (!s_hk_loaded) return NULL;

    ssh_conn_t *c = calloc(1, sizeof(*c));
    if (!c) return NULL;
    c->rx = malloc(SSH_RX_BUF_SIZE);
    c->tx = malloc(SSH_TX_BUF_SIZE);
    if (!c->rx || !c->tx) {
        free(c->rx);
        free(c->tx);
        free(c);
        return NULL;
    }
    c->fd = fd;
    c->abort_fn = abort_fn;

    /* 1 s receive poll so kick/shutdown/timeouts are noticed; bounded sends */
    struct timeval tv = { .tv_sec = 1, .tv_usec = 0 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    tv.tv_sec = 10;
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    return c;
}

void ssh_conn_free(ssh_conn_t *c)
{
    if (!c) return;
    if (c->rxd.key_id != PSA_KEY_ID_NULL) psa_destroy_key(c->rxd.key_id);
    if (c->txd.key_id != PSA_KEY_ID_NULL) psa_destroy_key(c->txd.key_id);
    /* Wipe decrypted traffic (passwords, command output) from the heap */
    secure_zeroize(c->rx, SSH_RX_BUF_SIZE);
    secure_zeroize(c->tx, SSH_TX_BUF_SIZE);
    free(c->rx);
    free(c->tx);
    secure_zeroize(c, sizeof(*c));
    free(c);
}

esp_err_t ssh_handshake(ssh_conn_t *c, uint32_t timeout_ms)
{
    int64_t deadline = esp_timer_get_time() + (int64_t)timeout_ms * 1000;

    if (send_all(c, (const uint8_t *)SSH_VERSION_STR "\r\n", sizeof(SSH_VERSION_STR) + 1) != 0) {
        return ESP_FAIL;
    }

    /* Client may send other lines before its version string (RFC 4253 4.2) */
    for (int lines = 0; ; lines++) {
        if (lines >= SSH_MAX_VERSION_LINES) return ESP_FAIL;
        size_t pos = 0;
        for (;;) {
            uint8_t ch;
            if (read_exact(c, &ch, 1, deadline) < 0) return ESP_FAIL;
            if (ch == '\n') break;
            if (pos >= sizeof(c->v_c) - 1) return ESP_FAIL;
            c->v_c[pos++] = (char)ch;
        }
        if (pos > 0 && c->v_c[pos - 1] == '\r') pos--;
        c->v_c[pos] = '\0';
        if (strncmp(c->v_c, "SSH-", 4) == 0) break;
    }
    if (strncmp(c->v_c, "SSH-2.0-", 8) != 0 && strncmp(c->v_c, "SSH-1.99-", 9) != 0) {
        ESP_LOGW(TAG, "Unsupported client version");
        return ESP_FAIL;
    }

    if (send_kexinit(c) != ESP_OK) return ESP_FAIL;

    uint8_t *p;
    int n = read_packet(c, &p, deadline);
    if (n < 0 || p[0] != SSH_MSG_KEXINIT) {
        /* With strict kex, KEXINIT must be the very first packet; we require
         * it from every client, which only rejects broken implementations. */
        ESP_LOGW(TAG, "Expected KEXINIT");
        return ESP_FAIL;
    }
    return do_kex(c, p, n, deadline);
}

void ssh_set_authenticated(ssh_conn_t *c)
{
    c->authenticated = true;
}

int ssh_recv(ssh_conn_t *c, uint8_t **payload, uint32_t timeout_ms)
{
    /* One deadline for the whole call. Restarting it for every skipped
     * IGNORE/DEBUG or rekey let a client that never logs in hold the only
     * session slot forever (and stretch the idle timeout). */
    int64_t deadline = timeout_ms ? esp_timer_get_time() + (int64_t)timeout_ms * 1000 : 0;
    for (;;) {
        int n = read_packet(c, payload, deadline);
        if (n < 0) return n;

        switch ((*payload)[0]) {
        case SSH_MSG_IGNORE:
        case SSH_MSG_DEBUG:
        case SSH_MSG_UNIMPLEMENTED:
            continue;
        case SSH_MSG_DISCONNECT:
            return SSH_ERR_CLOSED;
        case SSH_MSG_KEXINIT:
            /* Client-initiated re-key. Each costs an X25519 and an ECDSA
             * signature, so an unauthenticated client gets only a few. */
            if (!c->authenticated && c->preauth_rekeys++ >= SSH_MAX_PREAUTH_REKEYS) {
                ssh_send_disconnect(c, SSH_DISCONNECT_PROTOCOL_ERROR, "too many key exchanges");
                return SSH_ERR_PROTO;
            }
            if (do_kex(c, *payload, n, esp_timer_get_time() + 60LL * 1000000) != ESP_OK) {
                return SSH_ERR_PROTO;
            }
            continue;
        case SSH_MSG_NEWKEYS:
        case SSH_MSG_KEX_ECDH_INIT:
            return SSH_ERR_PROTO;
        default:
            return n;
        }
    }
}
