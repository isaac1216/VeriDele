#ifndef VERIDELE_TREE_H
#define VERIDELE_TREE_H
#include <stddef.h>
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif
/* Paper protocol, opaque handles.
 * Outputs ending in 16/32/34/36 denote fixed-size byte buffers. Release every returned
 * handle. Domain dimensions 1..8. Timestamps and freshness are in seconds. */
int32_t vd_release(uint64_t handle);
int32_t vd_public_key(uint64_t key,uint8_t *out32);
int32_t vd_blob_len(uint64_t blob,size_t *len);
int32_t vd_blob_copy(uint64_t blob,uint8_t *out,size_t capacity);
/* Each participant binds its local parser to the same public domain rules.
 * vd_tree_publish uses rule version 1. Change the version when tool IDs,
 * units, or extraction semantics change. It is local configuration only.
 * used_masks has N bytes, one L-bit mask per tool.
 * Extract the tool and L fixed-unit values from the entire business request.
 * Return zero on success. Unused entries must be zero. This callback must be
 * deterministic, thread-safe, non-reentrant, and valid until all dependent
 * handles are released. Do not retain pointers into input or output buffers. */
typedef int32_t (*vd_extract)(const uint8_t *req,size_t len,uint32_t *tool,
  uint32_t *values,size_t dimensions);
int32_t vd_tree_publish(const uint8_t *dom16,uint32_t n,uint32_t dimensions,
  uint32_t block,uint32_t max_quota,uint32_t map_height,uint32_t freshness,
  const uint8_t *issuer_keys32,size_t count,const uint8_t *used_masks,
  vd_extract extract,uint64_t *out);
int32_t vd_tree_publish_versioned(const uint8_t *dom16,uint32_t rule_version,
  uint32_t n,uint32_t dimensions,uint32_t block,uint32_t max_quota,
  uint32_t map_height,uint32_t freshness,const uint8_t *issuer_keys32,
  size_t count,const uint8_t *used_masks,vd_extract extract,uint64_t *out);
int32_t vd_tree_key(uint64_t *out);
/* Policy: ceil(n/8) bitmap bytes, L little-endian u32 bounds, quota and expiry
 * (LE u32 each), then one depth byte. Unused high bits must be zero. */
typedef struct { uint64_t domain; const uint8_t *policy; size_t len; } vd_domain_grant;
/* sid_out16 receives a newly sampled session ID. Keep it for revocation.
 * All entries must agree on depth, expiry and h_D.
 * A multi-domain credential must select its sole invocation domain before proving.
 * Trusted clock callbacks return seconds, never reenter the gateway or throw. */
typedef uint32_t (*vd_clock)(void);
int32_t vd_tree_authorize(uint64_t issuer,uint64_t receiver,uint8_t *sid_out16,
  const vd_domain_grant *entries,size_t count,uint64_t *holder);
int32_t vd_tree_delegate(uint64_t parent,uint64_t receiver,const uint8_t *issuer_pk32,
  const vd_domain_grant *entries,size_t count,uint64_t *holder);
int32_t vd_tree_select_domain(uint64_t holder,const uint8_t *dom16);
int32_t vd_tree_pseudonym(uint64_t holder,uint8_t *out32);
int32_t vd_tree_verifier(uint64_t domain,uint64_t *gateway);
/* Both sides independently run the published extractor on the signed request.
 * On successful verification forward this same request. Return the tool result
 * and authenticated confirmation even on a tool error. Abort on denial or loss. */
int32_t vd_tree_prove(uint64_t holder,const uint8_t *req,size_t len,uint32_t ts,uint64_t *blob);
int32_t vd_tree_verify(uint64_t gateway,uint32_t first,const uint8_t *wire,size_t n,
  const uint8_t *req,size_t len,vd_clock clock,uint64_t *ack);
/* Only ctx (32 bytes) and sequence (LE u32) go on the authenticated channel. */
int32_t vd_tree_confirmation(uint64_t ack,uint8_t *out36);
int32_t vd_tree_confirm(uint64_t holder,uint64_t ack);
int32_t vd_tree_abort(uint64_t holder);
/* Reuse identical signed bytes across affected gateways and on retries. */
int32_t vd_tree_revoke_root(uint64_t issuer,const uint8_t *sid16,uint32_t expiry,uint64_t *blob);
int32_t vd_tree_revoke_child(uint64_t parent,const uint8_t *child_pk32,uint64_t *blob);
/* A return code of 0 indicates receipt processing. Inspect byte 32 for the
 * decision and byte 33 for the reason. Authenticate the response channel. */
int32_t vd_tree_process_revocation(uint64_t gateway,const uint8_t *wire,size_t len,vd_clock clock,uint8_t *out34);
int32_t vd_tree_check_receipt(const uint8_t *wire,size_t n,const uint8_t *ack,size_t len);
#ifdef __cplusplus
}
#endif
#endif
