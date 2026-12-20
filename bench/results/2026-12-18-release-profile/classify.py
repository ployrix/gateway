import re,sys,collections
us=float(sys.argv[2])
def strip(sym):
    sym=sym.replace(' (inlined)','')
    out=[];d=0
    for ch in sym:
        if ch=='<': d+=1
        elif ch=='>': d-=1
        elif d==0: out.append(ch)
    s=''.join(out)
    return s if s.strip(':') else sym[:80]
cats=[
 ('flat path (http1_flat)', r'http1_flat'),
 ('policy steps (proxy/router/limits/metrics...)', r'proxy::|router::|limits::|metrics|overload|balanc|health|passive|middleware|access_log|host::|snapshot|ArcSwap|arc_swap|conclude|route_|forwarded|strip_hop|InFlightBody|HoldBody'),
 ('upstream exchange (client/http1_upstream)', r'http1_upstream|client::|RawConn|RawLease|H1Pool|FastBody|Decoder|round_trip|lease'),
 ('conn watch / ConnBody', r'conn_watch|ConnBody|park::|Parked'),
 ('client loop (http1_server)', r'http1_server|server::'),
 ('runtime (tokio/mio)', r'tokio|mio::|connection_workers'),
]
cats=[(n,re.compile(p)) for n,p in cats]
def kind(lf):
    if re.match(r'^(__)?mem(cpy|set|move|chr|cmp)',lf): return 'mem*'
    if re.search(r'mi_|malloc|free|realloc|alloc::|drop_in_place|drop_glue',lf): return 'alloc/drop'
    if re.search(r'writev|recv|send|epoll|syscall|read|write$|clock_gettime|__vdso|sccp|ioctl|close|shutdown|accept',lf): return 'syscall stub'
    if re.search(r'http::|httparse|HeaderMap|header',lf): return 'http crate'
    if re.search(r'tokio|mio',lf): return 'tokio'
    if re.search(r'bytes::',lf): return 'bytes'
    return 'own/other'
tot=0; by=collections.Counter(); bk=collections.Counter(); leafs=collections.Counter(); catleaf=collections.Counter(); stack=[]
def flush():
    global tot
    if not stack: return
    tot+=1; lf=stack[0]; cat='other'
    for f in stack:
        m=[n for n,p in cats if p.search(f)]
        if m: cat=m[0]; break
    k=kind(lf)
    by[cat]+=1; bk[(cat,k)]+=1; leafs[lf[:90]]+=1; catleaf[(cat,lf[:75])]+=1
for l in open(sys.argv[1]):
    l=l.rstrip('\n')
    if not l.strip(): flush(); stack=[]; continue
    p=l.split(None,1)
    if len(p)==2: stack.append(strip(p[1]))
flush()
print('samples',tot,'scaled to user us/req',us)
for c,n in by.most_common():
    print('%-46s %5.1f%% %5.2f us | '%(c,100*n/tot,us*n/tot)+', '.join('%s %.2f'%(k[1],us*v/tot) for k,v in sorted(bk.items(),key=lambda kv:-kv[1]) if k[0]==c and us*v/tot>=0.05))
kk=collections.Counter()
for (c,k),v in bk.items(): kk[k]+=v
print('BY LEAF KIND: '+', '.join('%s %.2f'%(k,us*v/tot) for k,v in kk.most_common()))
print('TOP LEAVES')
for f,n in leafs.most_common(28): print('  %.2f %s'%(us*n/tot,f))
for c in [x[0] for x in cats]:
    print('--',c)
    for (cc,f),n in [x for x in catleaf.most_common() if x[0][0]==c][:9]: print('   %.2f %s'%(us*n/tot,f))
