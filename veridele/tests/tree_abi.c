/* End-to-end test for the C API declared in veridele_tree.h. */
#include "veridele_tree.h"
#include <assert.h>

static unsigned reads, extracts;
/* The business operation is BUY(quantity, units), mapped locally to tool 0. */
static int32_t parse_order(const uint8_t *r,size_t len,uint32_t *tool,
                           uint32_t *values,size_t dimensions) {
    ++extracts;
    if (len != 3 || r[0] != 'B' || dimensions != 2) return -1;
    *tool = 0;
    values[0] = r[1];
    values[1] = r[2];
    return 0;
}
static uint32_t now(void) { ++reads; return 11; }
int main(void) {
    uint8_t dom[16]={1}, sid[16]={2}, pub[32], child[32], receipt[34];
    uint8_t wire[16384], req[]={'B',3,1}, masks[16]={3}, confirmation[36];
    uint8_t policy[]={1,0, 5,0,0,0, 6,0,0,0, 16,0,0,0, 100,0,0,0, 1};
    uint64_t d, issuer, owner, receiver, p, leaf, gw, call, ack, rev;
    size_t len;
    assert(!vd_tree_key(&issuer));
    assert(!vd_tree_key(&owner));
    assert(!vd_tree_key(&receiver));
    assert(!vd_public_key(issuer,pub));
    assert(!vd_tree_publish(dom,16,2,8,512,8,60,pub,1,masks,parse_order,&d));
    assert(!vd_tree_verifier(d,&gw));
    uint8_t second[16]={13};
    uint64_t d2;
    assert(!vd_tree_publish(second,16,2,8,512,8,60,pub,1,masks,parse_order,&d2));
    vd_domain_grant gs[]={{d,policy,sizeof policy},{d2,policy,sizeof policy}};
    assert(vd_tree_authorize(owner,receiver,sid,gs,2,&p)==-8);
    assert(!vd_tree_authorize(issuer,owner,sid,gs,2,&p));
    policy[sizeof policy-1]=0;
    uint64_t local, other_version;
    assert(!vd_tree_publish_versioned(dom,2,16,2,8,512,8,60,pub,1,masks,parse_order,&other_version));
    gs[0].domain=other_version;
    assert(vd_tree_delegate(p,receiver,pub,gs,2,&leaf)==-7);
    /* Same public rules, independently initialized local extractor. */
    assert(!vd_tree_publish_versioned(dom,1,16,2,8,512,8,60,pub,1,masks,parse_order,&local));
    gs[0].domain=local;
    assert(!vd_tree_delegate(p,receiver,pub,gs,2,&leaf));
    assert(!vd_tree_select_domain(leaf,dom));
    assert(!vd_tree_pseudonym(leaf,child));
    assert(!vd_tree_prove(leaf,req,sizeof req,10,&call));
    assert(!vd_blob_len(call,&len) && len<=sizeof wire);
    assert(!vd_blob_copy(call,wire,sizeof wire));
    assert(!vd_tree_verify(gw,1,wire,len,req,sizeof req,now,&ack));
    assert(reads==2 && extracts==2);
    assert(!vd_tree_confirmation(ack,confirmation));
    assert(confirmation[32]==1 && confirmation[33]==0 &&
           confirmation[34]==0 && confirmation[35]==0);
    for(size_t i=0;i<16;i++) assert(sid[i]==wire[32+i]);
    assert(!vd_tree_confirm(leaf,ack));
    assert(!vd_release(call));
    assert(!vd_release(ack));
    assert(!vd_tree_revoke_child(p,child,&rev));
    assert(!vd_blob_len(rev,&len) && len<=sizeof wire);
    assert(!vd_blob_copy(rev,wire,sizeof wire));
    assert(!vd_tree_process_revocation(gw,wire,len,now,receipt));
    assert(!vd_tree_check_receipt(wire,len,receipt,sizeof receipt));
    assert(receipt[32]==1 && receipt[33]==0);
    assert(!vd_tree_prove(leaf,req,sizeof req,12,&call));
    assert(!vd_blob_len(call,&len) && len<=sizeof wire);
    assert(!vd_blob_copy(call,wire,sizeof wire));
    assert(vd_tree_verify(gw,0,wire,len,req,sizeof req,now,&ack)==-11);
    assert(extracts==3); /* A revoked path stops before V calls Extract. */
    assert(!vd_tree_abort(leaf));
    uint64_t handles[]={local,other_version,d,issuer,owner,receiver,p,leaf,gw,call,rev};
    for(size_t i=0;i<sizeof handles/sizeof handles[0];i++)
        assert(!vd_release(handles[i]));
    return 0;
}
