/* C interface to qkd-rust. One qkd_party is one side of one session and must
 * not be used from two threads at once. */
#ifndef QKD_H
#define QKD_H

#include <stddef.h>
#include <stdint.h>

typedef struct qkd_party qkd_party;

/* Memory owned by the library; release with qkd_buf_free. */
typedef struct {
  uint8_t *data;
  size_t len;
} qkd_buf;

/* config_json: see the Config type. pool_path: the pre-shared key file, or NULL
 * to run WITHOUT authentication (tests only). intensities: NULL for single
 * photons. On failure the result is NULL and *err holds the reason. */
qkd_party *qkd_alice_new(const uint8_t *config_json, size_t config_len, const char *pool_path,
                         const uint8_t *bits, const uint8_t *bases, const uint8_t *intensities,
                         size_t pulses, qkd_buf *err);
/* Alice's side of BBM92, where both sides measure. */
qkd_party *qkd_alice_new_bbm92(const uint8_t *config_json, size_t config_len, const char *pool_path,
                               const uint8_t *detected, const uint8_t *bases, const uint8_t *bits,
                               size_t slots, qkd_buf *err);
qkd_party *qkd_bob_new(const uint8_t *config_json, size_t config_len, const char *pool_path,
                       const uint8_t *detected, const uint8_t *bases, const uint8_t *bits,
                       size_t slots, qkd_buf *err);

/* Frames in *out are each preceded by their length (4 bytes, little endian).
 * qkd_start is for Alice only. A return value other than 0 means the session
 * failed: *err holds the reason and *out the frame that tells the peer. */
int qkd_start(qkd_party *party, qkd_buf *out, qkd_buf *err);
int qkd_handle(qkd_party *party, const uint8_t *frame, size_t len, qkd_buf *out, qkd_buf *err);

/* Returns 1 and fills *key and *stats_json once the session is complete. */
int qkd_outcome(const qkd_party *party, qkd_buf *key, qkd_buf *stats_json);

void qkd_party_free(qkd_party *party);
void qkd_buf_free(qkd_buf buf);

#endif
