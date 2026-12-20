import re,sys,collections
us=float(sys.argv[2])
pats=collections.OrderedDict([
 ('any http::header frame (maps, names, values)', r'http::header'),
 ('HeaderMap drop', r'drop_(glue|in_place).*HeaderMap|HeaderMap.*drop|drop.*header::map'),
 ('http::uri', r'http::uri'),
 ('http::request/response/Extensions/Parts', r'http::(request|response|extensions)'),
 ('parse_simple (request head)', r'http1_server::parse_simple'),
 ('encode_head (response to client)', r'http1_server::encode_head'),
 ('upstream encode (request to upstream)', r'encode_request|RawLease.*encode|RawConn.*encode|::encode::'),
 ('upstream response head parse', r'parse_response|http1_upstream::parse|into_response'),
 ('prepare/upstream_request_headers', r'prepare_upstream_headers|upstream_request_headers'),
 ('strip_hop_by_hop', r'strip_hop_by_hop'),
 ('conclude (metrics, access record)', r'proxy::conclude'),
 ('allocator (mi_/malloc/free)', r'(^|[^a-z])(mi_|_mi_|malloc|free|realloc|calloc)'),
 ('memcpy/memmove', r'mem(cpy|move|set)'),
 ('bytes crate', r'bytes::'),
 ('tokio timers', r'tokio::time|timer|Sleep|put_timer'),
 ('wakers', r'waker'),
])
pats={k:re.compile(v) for k,v in pats.items()}
tot=0; inc=collections.Counter(); hdr_or_alloc=0; stack=[]
def flush():
    global tot,hdr_or_alloc
    if not stack: return
    tot+=1; s='\n'.join(stack)
    for k,p in pats.items():
        if p.search(s): inc[k]+=1
    # header-map work incl. its allocations/copies
    if pats['any http::header frame (maps, names, values)'].search(s) or pats['http::uri'].search(s) or pats['http::request/response/Extensions/Parts'].search(s): hdr_or_alloc+=1
for l in open(sys.argv[1]):
    l=l.rstrip('\n')
    if not l.strip(): flush(); stack=[]; continue
    p=l.split(None,1)
    if len(p)==2: stack.append(p[1])
flush()
print('inclusive, scaled to',us,'us (groups overlap)')
for k,n in inc.most_common(): print('  %5.2f us %5.1f%%  %s'%(us*n/tot,100*n/tot,k))
print('  %5.2f us  http types in the stack at all (maps+uri+request/response)'%(us*hdr_or_alloc/tot))
