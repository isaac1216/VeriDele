/* Typed allocation/timing adapter; official CapAgent is compiled unmodified.
   Tool authorization is represented by native <=64-bit BITMAP restrictions.
   N=256 uses four independent bitmap keys, each included in every request. */
#include "capability.h"
#include <openssl/evp.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <time.h>
static EVP_PKEY *issuer;

static uint64_t tick(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (uint64_t)t.tv_sec * 1000000000ULL + t.tv_nsec;
}

int audit_init(void) {
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_id(EVP_PKEY_ED25519, NULL);
    if (!c)
        return -1;
    int ok = EVP_PKEY_keygen_init(c) > 0 && EVP_PKEY_keygen(c, &issuer) > 0;
    EVP_PKEY_CTX_free(c);
    return ok ? 0 : -1;
}

static cap_info_t *info(const char *masks, int flags) {
    cap_info_t *p = calloc(1, sizeof(*p));
    if (!p)
        return NULL;
    p->expires_at = time(NULL) + 3600;
    p->flags = flags;
    char *copy = strdup(masks), *save = NULL;
    if (!copy) {
        free(p);
        return NULL;
    }
    for (char *s = strtok_r(copy, "|", &save); s; s = strtok_r(NULL, "|", &save)) {
        size_t n = strlen(s);
        if (p->restrict_count >= 4 || n > 18 || n == 0) {
            free(copy);
            free(p);
            return NULL;
        }
        cap_restrict_t *r = &p->restricts[p->restrict_count];
        r->key = ++p->restrict_count;
        r->mode = CAP_LIMIT_MODE_BITMAP;
        r->value_len = (uint8_t)n;
        memcpy(r->value, s, n);
    }
    free(copy);
    return p;
}

void *runtime_root(const char *masks, int flags, int *status, uint64_t *ns) {
    uint64_t start = tick();
    cap_info_t *i = info(masks, flags);
    cap_t *c = calloc(1, sizeof(*c));
    *status = i && c ? cap_generate_with_pkey(issuer, c, i, "VeriDele comparison", NULL) : -1;
    free(i);
    if (*status) { free(c); return NULL; }
    *ns = tick() - start;
    return c;
}

void *runtime_derive(void *parent, const char *masks, int flags, int *status, uint64_t *ns) {
    uint64_t start = tick();
    cap_info_t *i = info(masks, flags);
    cap_t *c = calloc(1, sizeof(*c));
    *status = i && c ? cap_derive_with_pkey(issuer, parent, c, i) : -1;
    free(i);
    if (*status) { free(c); return NULL; }
    *ns = tick() - start;
    return c;
}

static void *audit_request(void *cap, const char *text, int *status) {
    cap_params_t p;
    memset(&p, 0, sizeof(p));
    *status = cap_params_parse_text(text, NULL, &p);
    if (*status)
        return NULL;
    cap_verify_t *v = calloc(1, sizeof(*v));
    if (!v) {
        *status = -1;
        return NULL;
    }
    *status = cap_request_with_pkey(issuer, cap, v, &p);
    if (*status) {
        free(v);
        return NULL;
    }
    return v;
}

static int audit_json(void *r, char *b, int n) {
    return cap_request_to_json_buffer(r, b, n);
}

static void audit_free_req(void *p) {
    cap_verify_t *v = p;
    free(v->cap_info_chain.data);
    list_destroy_full(&v->cap_info_chain.next, NULL);
    free(v);
}

void audit_free_cap(void *p) {
    cap_free(p);
}

#include <stdio.h>
#include <inttypes.h>
#include <openssl/sha.h>

/* Encode the bitmap parameters and request digest. */
static int request_text(char *text, unsigned n, const unsigned char *env, size_t len) {
    if (n > 256 || len < 4) return -1;
    uint32_t tool = (uint32_t)env[0] | ((uint32_t)env[1]<<8) |
                    ((uint32_t)env[2]<<16) | ((uint32_t)env[3]<<24);
    if (tool >= n) return -1;
    unsigned char digest[SHA256_DIGEST_LENGTH];
    if (!SHA256(env,len,digest)) return -1;
    size_t pos=0;
    for (unsigned j=0; j<(n+63)/64; ++j) {
        uint64_t value = j==tool/64 ? UINT64_C(1)<<(tool%64) : 0;
        pos += sprintf(text+pos,"%u=0x%" PRIx64 ";",j+1,value);
    }
    pos += sprintf(text+pos,"250=");
    for (size_t i=0;i<sizeof digest;++i) pos+=sprintf(text+pos,"%02x",digest[i]);
    return 0;
}

int runtime_make(void *leaf,unsigned n,const unsigned char *env,size_t len,
                 char *out,int cap,uint64_t *ns) {
    char text[256];
    uint64_t start=tick();
    if(request_text(text,n,env,len)) return -1;
    int status=0;
    void *req=audit_request(leaf,text,&status);
    if(!req || status) return -1;
    int size=audit_json(req,out,cap);
    audit_free_req(req);
    *ns=tick()-start;
    return size;
}

typedef int (*register_fn)(void *,const uint8_t *,size_t);
int runtime_verify_wire(void *root,unsigned n,const unsigned char *env,size_t len,
                        const char *json,void *seen,register_fn insert,uint64_t *stats) {
    char text[256];
    uint64_t start=tick();
    if(request_text(text,n,env,len)) return -1;
    cap_params_t p={0};
    int rc=cap_params_parse_text(text,NULL,&p);
    if(rc) return rc;
    cap_verify_t *v=calloc(1,sizeof(*v));
    if(!v)return -1;
    rc=cap_request_from_json_buffer(v,json);
    if(!rc) {
        uint64_t t=tick();
        rc=cap_verify(root,v,&p,NULL,NULL,NULL);
        stats[1]=tick()-t;
        if(!rc) {
            t=tick();
            if(!insert(seen,v->cap_verify_info.uid,CAP_VERIFY_UID_LEN)) rc=-2;
            stats[2]=tick()-t;
        }
    }
    audit_free_req(v);
    stats[0]=tick()-start;
    return rc;
}
