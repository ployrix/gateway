#!/usr/bin/env python3
"""Paired comparison of builds of the gateway, NGINX, Traefik and Caddy on one Docker host.

All servers run at once and idle; each round loads one after the other for a
few seconds, in a new random order, so that what else the host does hits all
of them alike. CPU is read from each server's cgroup. Raw results go to
bench/results/, one JSON object per line.

  scripts/bench-pairs.py --servers gw:old,gw:dev,nginx,traefik --scenarios short,static --rounds 8 [--secs 3] [--conns 64]

`gw:<tag>` is the local image ployrix-gateway:<tag> (scripts/build-image.sh),
`gw:<tag>+NAME=value` the same with an environment variable. `nginx:<tag>` and
`nginx-tuned:<tag>` take another build of NGINX than stable-alpine, which is
compiled for size. Images are never pulled: have them first.

Every server gets what it needs to be measured at its best with the same work:
as many workers as it has CPUs (NGINX by its setting, Traefik and Caddy by
GOMAXPROCS, since Go does not look at a container's limit), and room for 512
idle connections to the application. `nginx-tuned` adds what NGINX's manual
has for these loads: open_file_cache, a listening socket per worker, and
larger buffers. A row with failed requests is marked: it is not equal work.
"""
import argparse, json, math, os, shutil, random, statistics as st, subprocess as sp, sys, tempfile, time, datetime

ap = argparse.ArgumentParser()
ap.add_argument('--servers', default='gw:s0,nginx')
ap.add_argument('--scenarios', default='minimal,short')
ap.add_argument('--rounds', type=int, default=6)
ap.add_argument('--secs', type=int, default=3)
ap.add_argument('--warm', type=int, default=1)
ap.add_argument('--conns', type=int, default=64)
ap.add_argument('--cpus', default='2')
ap.add_argument('--lgcpus', default='4')
ap.add_argument('--bench', default='ployrix-gateway-bench:dev')
ap.add_argument('--tag', default='')
ap.add_argument('--env', default='', help='environment of all gateways: A=1,B=2')
ap.add_argument('--access-log', action='store_true', help='every server writes a line for each request; the lines are counted')
ap.add_argument('--keep', action='store_true')
a = ap.parse_args()
servers = a.servers.split(',')
workers = max(1, math.ceil(float(a.cpus)))
R = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
run = f'gwab{int(time.time())}'
label = f'dev.ployrix.run={run}'
work = tempfile.mkdtemp(prefix='gwab')
os.chmod(work, 0o755)
NGINX = 'stable-alpine'
TRAEFIK = 'traefik:v3.5@sha256:16acb89c6db341182970d6fdafece31303b0a380a8ed7aa51682e225229bf1d2'
CADDY = 'caddy:2-alpine'
PHP = 'php:8.4-fpm-alpine'

def sh(*c, check=True, timeout=120):
    r = sp.run(c, capture_output=True, text=True, timeout=timeout)
    if check and r.returncode:
        raise SystemExit(f'{" ".join(c)[:300]}\n{r.stdout[-2000:]}{r.stderr[-2000:]}')
    return r.stdout.strip()

def docker(*c, **k): return sh('docker', *c, **k)
def start(name, image, *opts, cmd=()):
    docker('run', '-d', '--pull=never', '--label', label, '--name', f'{run}-{name}', '--network', run,
           '--ulimit', 'nofile=65535:65535', '--sysctl', 'net.ipv4.ip_local_port_range=10240 65535', *opts, image, *cmd)
    return docker('inspect', '-f', '{{(index .NetworkSettings.Networks "%s").IPAddress}}' % run, f'{run}-{name}')

def cleanup():
    ids = docker('ps', '-aq', '--filter', f'label={label}').split()
    if ids: docker('rm', '-f', *ids)
    docker('network', 'rm', run, check=False)
    docker('volume', 'rm', f'{run}-www', check=False)
    sp.run(['rm', '-rf', work])

SCEN = {
    # name: (port, host, path, expect bytes, env)
    'minimal':   (8000, 'bench.test', '/', 13, {}),
    'short':     (8000, 'bench.test', '/', 13, {'LOADGEN_CLOSE': '1'}),
    '4k':        (8000, 'bench.test', '/4k', 4096, {}),
    '256k':      (8000, 'bench.test', '/256k', 262144, {}),
    'stream':    (8000, 'bench.test', '/stream', 8192, {}),
    'ws':        (8000, 'bench.test', '/ws', 16, {'LOADGEN_WS': '1'}),
    # An application that speaks HTTP/2 without TLS, as gRPC servers do.
    'h2app':     (8000, 'h2.test', '/', 13, {}),
    'h2app-256k':(8000, 'h2.test', '/256k', 262144, {}),
    'tls1':      (8443, 'bench.test', '/', 13, {'TLS': '1'}),
    'tls2':      (8443, 'bench.test', '/', 13, {'TLS': '1', 'LOADGEN_PROTO': 'h2'}),
    'tls2-256k': (8443, 'bench.test', '/256k', 262144, {'TLS': '1', 'LOADGEN_PROTO': 'h2'}),
    'tlsshort':  (8443, 'bench.test', '/', 13, {'TLS': '1', 'LOADGEN_CLOSE': '1', 'LOADGEN_TLS_PROVIDER': 'aws-lc-pq'}),
    'static':    (8000, 'static.test', '/page.html', 1024, {}),
    'static30k': (8000, 'static.test', '/app.css', 30000, {}),
    'static300k':(8000, 'static.test', '/photo.jpg', 300000, {}),
    'static3m':  (8000, 'static.test', '/film.mp4', 3000000, {}),
    'statictls': (8443, 'static.test', '/page.html', 1024, {'TLS': '1', 'LOADGEN_PROTO': 'h2'}),
    'gzip':      (8000, 'zip.test', '/app.js', None, {'LOADGEN_HEADERS': 'Accept-Encoding: gzip'}),
    # Compressed as it passes: a client that takes gzip only, and one that takes all a browser does.
    'zipjson':   (8000, 'text.test', '/json', None, {'LOADGEN_HEADERS': 'Accept-Encoding: gzip'}),
    'zippage':   (8000, 'text.test', '/page', None, {'LOADGEN_HEADERS': 'Accept-Encoding: gzip'}),
    'webjson':   (8000, 'text.test', '/json', None, {'LOADGEN_HEADERS': 'Accept-Encoding: gzip, deflate, br, zstd'}),
    'webpage':   (8000, 'text.test', '/page', None, {'LOADGEN_HEADERS': 'Accept-Encoding: gzip, deflate, br, zstd'}),
    'php':       (8000, 'php.test', '/hello.php', None, {}),
    'phpcached': (8000, 'cache.test', '/cached.php', None, {}),
    'cached':    (8000, 'kept.test', '/cached', 64, {}),
}
want = a.scenarios.split(',')
need_php = any(w.startswith('php') for w in want)
try:
    docker('network', 'create', '--label', label, run)
    b1 = start('b1', a.bench, '--cpus', '2', cmd=('/bench-backend', '0.0.0.0:8080'))
    b2 = start('b2', a.bench, '--cpus', '2', cmd=('/bench-backend', '0.0.0.0:8080'))
    start('cg', 'busybox:1.37', '-v', '/sys/fs/cgroup:/cg:ro', '--privileged', '--pid', 'host', cmd=('sleep', '86400'))
    os.makedirs(f'{work}/certs'); os.makedirs(f'{work}/www')
    docker('run', '--rm', '--pull=never', '--label', label, '--user', f'{os.getuid()}:{os.getgid()}', '-v', f'{work}/certs:/certs',
           a.bench, '/bench-backend', '--gen-cert', '/certs', 'bench.test')
    os.makedirs(f'{work}/certs/static')
    docker('run', '--rm', '--pull=never', '--label', label, '--user', f'{os.getuid()}:{os.getgid()}', '-v', f'{work}/certs/static:/certs',
           a.bench, '/bench-backend', '--gen-cert', '/certs', 'static.test')
    www = f'{work}/www'
    open(f'{www}/page.html', 'w').write('x' * 1024)
    random.seed(7)
    words = [''.join(random.choice('abcdefghijklmnopqrstuvwxyz') for _ in range(random.randint(2, 11))) for _ in range(900)]
    text = lambda n: (' '.join(random.choice(words) for _ in range(n // 4)))[:n]
    open(f'{www}/app.css', 'w').write(text(30000))
    open(f'{www}/app.js', 'w').write(text(60000))
    open(f'{www}/photo.jpg', 'wb').write(random.randbytes(300000))
    open(f'{www}/film.mp4', 'wb').write(random.randbytes(3000000))
    open(f'{www}/hello.php', 'w').write("<?php\n$s = 0;\nfor ($i = 0; $i < 1000; $i++) { $s += $i; }\nheader('Content-Type: text/html; charset=utf-8');\necho \"<!doctype html><title>bench</title><p>sum $s</p>\\n\";\n")
    open(f'{www}/cached.php', 'w').write("<?php\nheader('Cache-Control: public, max-age=300');\nheader('Content-Type: text/html; charset=utf-8');\necho '<!doctype html><title>cached</title><p>', str_repeat('text ', 1000), '</p>';\n")
    for f in os.listdir(www): os.chmod(f'{www}/{f}', 0o644)
    # The site on a volume of the VM: a macOS folder is far slower and would hide the servers.
    docker('volume', 'create', '--label', label, f'{run}-www')
    docker('run', '--rm', '--pull=never', '--label', label, '-v', f'{www}:/from:ro', '-v', f'{run}-www:/to', 'busybox:1.37', 'sh', '-c', 'cp /from/* /to/ && chmod 755 /to')
    fpm = '127.0.0.1'
    # A child of PHP-FPM belongs to one kept connection. With as many as every
    # worker of a server can want at once, none waits for one that another
    # worker keeps idle.
    children = max(32, a.conns * workers)
    if need_php:
        open(f'{work}/docker.conf', 'w').write('[global]\nerror_log = /proc/self/fd/2\n[www]\ncatch_workers_output = yes\n')
        open(f'{work}/zz.conf', 'w').write('[global]\ndaemonize = no\n[www]\nlisten = 9000\nlisten.backlog = 4096\npm = static\npm.max_children = ' + str(children) + '\n')
        fpms = {}
    gwconf = lambda fpm: {
        "version": 1, "limits": {"max_connections_per_client": 0}, "cache": {"memory_bytes": 67108864},
        "certificates": [{"name": "bench", "hosts": ["bench.test"], "cert_path": "/certs/cert.pem", "key_path": "/certs/key.pem", "default": True},
                         {"name": "static", "hosts": ["static.test"], "cert_path": "/certs/static/cert.pem", "key_path": "/certs/static/key.pem"}],
        "listeners": [{"name": "web", "address": "0.0.0.0:8000", "protocol": "http"}, {"name": "tls", "address": "0.0.0.0:8443", "protocol": "https"}],
        "upstreams": [{"id": "u", "tenant": "b", "targets": [{"address": f"{b1}:8080"}]},
                      {"id": "h", "tenant": "b", "protocol": "h2c", "targets": [{"address": f"{b1}:8080"}]}],
        "routes": [
            {"id": "r", "tenant": "b", "listeners": ["web", "tls"], "hosts": ["bench.test"], "action": {"type": "forward", "upstream": "u"}},
            {"id": "h", "tenant": "b", "listeners": ["web"], "hosts": ["h2.test"], "action": {"type": "forward", "upstream": "h"}},
            {"id": "s", "tenant": "b", "listeners": ["web", "tls"], "hosts": ["static.test"], "action": {"type": "static", "root": "/srv/www"}},
            {"id": "z", "tenant": "b", "listeners": ["web"], "hosts": ["zip.test"], "middlewares": {"compress": True}, "action": {"type": "static", "root": "/srv/www"}},
            {"id": "x", "tenant": "b", "listeners": ["web"], "hosts": ["text.test"], "middlewares": {"compress": True}, "action": {"type": "forward", "upstream": "u"}},
            {"id": "k", "tenant": "b", "listeners": ["web"], "hosts": ["kept.test"], "middlewares": {"cache": {"default_ttl_seconds": 300}}, "action": {"type": "forward", "upstream": "u"}},
            *([{"id": "p", "tenant": "b", "listeners": ["web"], "hosts": ["php.test"], "action": {"type": "php", "root": "/srv/www", "fpm": f"{fpm}:9000", "fpm_root": "/srv/www", "max_connections": children}},
               {"id": "c", "tenant": "b", "listeners": ["web"], "hosts": ["cache.test"], "middlewares": {"cache": {}}, "action": {"type": "php", "root": "/srv/www", "fpm": f"{fpm}:9000", "fpm_root": "/srv/www", "max_connections": children}}] if need_php else []),
        ]}
    def ngx(fpm, tuned):
        php = f'''
  # For each worker: as many as it has clients at most.
  upstream php {{ server {fpm}:9000; keepalive {a.conns}; }}
  fastcgi_cache_path /tmp/fcache levels=1:2 keys_zone=fc:16m max_size=256m inactive=10m;
  server {{ listen 8000; server_name php.test; root /srv/www;
    location ~ \\.php$ {{ try_files $uri =404; include fastcgi_params; fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name; fastcgi_pass php; fastcgi_keep_conn on; }} }}
  server {{ listen 8000; server_name cache.test; root /srv/www;
    location ~ \\.php$ {{ try_files $uri =404; include fastcgi_params; fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name; fastcgi_pass php; fastcgi_keep_conn on;
      fastcgi_cache fc; fastcgi_cache_key $scheme$host$request_uri; fastcgi_cache_lock on; add_header X-Cache $upstream_cache_status; }} }}''' if need_php else ''
        own = ' reuseport' if tuned else ''
        return f'''worker_processes {workers}; worker_rlimit_nofile 65535; events {{ worker_connections 8192; }}
http {{ include /etc/nginx/mime.types; access_log {'/tmp/access.log combined buffer=256k flush=1s' if a.access_log else 'off'}; keepalive_requests 1000000; sendfile on; tcp_nopush on;
  {'open_file_cache max=1000 inactive=20s; open_file_cache_valid 30s; proxy_buffer_size 32k; proxy_buffers 16 32k; proxy_busy_buffers_size 64k;' if tuned else ''}
  ssl_protocols TLSv1.2 TLSv1.3; ssl_session_cache shared:SSL:10m; ssl_session_timeout 10m;
  map $http_upgrade $connection_upgrade {{ default upgrade; '' ''; }}
  proxy_cache_path /tmp/pcache levels=1:2 keys_zone=pc:16m max_size=64m inactive=10m use_temp_path=off;
  upstream backend {{ server {b1}:8080; keepalive 512; }}
  upstream backend2 {{ server {b1}:8080; keepalive 512; }}
  server {{ listen 8000 backlog=4096{own}; listen 8443 ssl backlog=4096{own}; http2 on; server_name bench.test; ssl_certificate /certs/cert.pem; ssl_certificate_key /certs/key.pem;
    location / {{ proxy_pass http://backend; proxy_http_version 1.1; proxy_set_header Upgrade $http_upgrade; proxy_set_header Connection $connection_upgrade; }} }}
  server {{ listen 8000; listen 8443 ssl; http2 on; server_name static.test; ssl_certificate /certs/static/cert.pem; ssl_certificate_key /certs/static/key.pem; root /srv/www; }}
  server {{ listen 8000; server_name zip.test; root /srv/www; gzip on; gzip_types text/css application/javascript text/javascript; }}
  server {{ listen 8000; server_name text.test; gzip on; gzip_proxied any; gzip_types text/css application/javascript application/json;
    location / {{ proxy_pass http://backend; proxy_http_version 1.1; proxy_set_header Connection ""; }} }}
  server {{ listen 8000; server_name h2.test; location / {{ proxy_pass http://backend2; proxy_http_version 2; }} }}
  server {{ listen 8000; server_name kept.test; location / {{ proxy_cache pc; proxy_cache_valid 200 5m; proxy_pass http://backend; proxy_http_version 1.1; proxy_set_header Connection ""; }} }}
{php}
}}'''
    traefik = f'''http:
  routers:
    r: {{rule: "Host(`bench.test`)", entryPoints: [web], service: s}}
    t: {{rule: "Host(`bench.test`)", entryPoints: [websecure], tls: {{}}, service: s}}
    x: {{rule: "Host(`text.test`)", entryPoints: [web], middlewares: [zip], service: s}}
    h: {{rule: "Host(`h2.test`)", entryPoints: [web], service: h}}
  middlewares:
    zip: {{compress: {{}}}}
  services:
    s: {{loadBalancer: {{servers: [{{url: "http://{b1}:8080"}}]}}}}
    h: {{loadBalancer: {{servers: [{{url: "h2c://{b1}:8080"}}]}}}}
tls:
  stores: {{default: {{defaultCertificate: {{certFile: /certs/cert.pem, keyFile: /certs/key.pem}}}}}}
'''
    caddy_log = '\n  log {\n    output file /tmp/access.log {\n      roll_disabled\n    }\n    format json\n  }' if a.access_log else ''
    caddy = f'''{{
  auto_https off
  admin off
}}
http://bench.test:8000 {{{caddy_log}
  reverse_proxy {b1}:8080 {{
    transport http {{
      keepalive_idle_conns_per_host 512
    }}
  }}
}}
https://bench.test:8443 {{{caddy_log}
  tls /certs/cert.pem /certs/key.pem
  reverse_proxy {b1}:8080 {{
    transport http {{
      keepalive_idle_conns_per_host 512
    }}
  }}
}}
http://text.test:8000 {{{caddy_log}
  encode zstd gzip
  reverse_proxy {b1}:8080 {{
    transport http {{
      keepalive_idle_conns_per_host 512
    }}
  }}
}}
http://h2.test:8000 {{{caddy_log}
  reverse_proxy h2c://{b1}:8080
}}
http://static.test:8000 {{{caddy_log}
  root * /srv/www
  file_server
}}
http://zip.test:8000 {{{caddy_log}
  root * /srv/www
  encode gzip
  file_server
}}
https://static.test:8443 {{{caddy_log}
  tls /certs/static/cert.pem /certs/static/key.pem
  root * /srv/www
  file_server
}}
'''
    addr = {}
    # The same room for everybody's log: a full one would no longer be written.
    vols = ('-v', f'{work}/certs:/certs:ro', '-v', f'{run}-www:/srv/www:ro', '--tmpfs', '/tmp:rw,size=' + ('3g' if a.access_log else '128m'))
    for i, s in enumerate(servers):
        n = f's{i}'
        php = ''
        if need_php and not s.startswith(('traefik', 'caddy')):
            php = start(f'fpm{i}', PHP, '--cpus', '4', '-v', f'{run}-www:/srv/www:ro', '-v', f'{work}/docker.conf:/usr/local/etc/php-fpm.d/docker.conf:ro',
                        '-v', f'{work}/zz.conf:/usr/local/etc/php-fpm.d/zz-docker.conf:ro')
        kind, _, rest = s.partition(':')
        env = []
        if kind == 'gw':
            img, _, extra = rest.partition('+')
            for kv in [e for e in (a.env.split(',') + extra.split('+')) if e]: env += ['-e', kv]
            open(f'{work}/{n}.json', 'w').write(json.dumps(gwconf(php)))
            addr[s] = start(n, f'ployrix-gateway:{img}', '--cpus', a.cpus, '-e', 'RUST_LOG=warn', *env, *vols,
                            '-v', f'{work}/{n}.json:/etc/ployrix-gateway/gateway.json:ro', '--entrypoint', '/ployrix-gateway',
                            cmd=('--config', '/etc/ployrix-gateway/gateway.json', *(('--access-log-file', '/tmp/access.log') if a.access_log else ())))
        elif kind in ('nginx', 'nginx-tuned'):
            open(f'{work}/{n}.conf', 'w').write(ngx(php, kind == 'nginx-tuned'))
            addr[s] = start(n, f'nginx:{rest or NGINX}', '--cpus', a.cpus, *vols, '-v', f'{work}/{n}.conf:/etc/nginx/nginx.conf:ro')
        elif kind == 'traefik':
            open(f'{work}/{n}.yml', 'w').write(traefik)
            addr[s] = start(n, TRAEFIK, '--cpus', a.cpus, '-e', f'GOMAXPROCS={workers}', *vols, '-v', f'{work}/{n}.yml:/etc/traefik/dyn.yml:ro',
                            cmd=('--entrypoints.web.address=:8000', '--entrypoints.websecure.address=:8443', '--providers.file.filename=/etc/traefik/dyn.yml', '--serverstransport.maxidleconnsperhost=512', '--log.level=ERROR',
                                 *(('--accesslog=true', '--accesslog.filepath=/tmp/access.log', '--accesslog.format=json', '--accesslog.bufferingsize=1000') if a.access_log else ())))
        elif kind == 'caddy':
            open(f'{work}/{n}.caddy', 'w').write(caddy)
            addr[s] = start(n, CADDY, '--cpus', a.cpus, '-e', f'GOMAXPROCS={workers}', *vols, '-v', f'{work}/{n}.caddy:/etc/caddy/Caddyfile:ro')
        else: raise SystemExit(f'unknown server {s}')
    cid = {s: docker('inspect', '-f', '{{.Id}}', f'{run}-s{i}') for i, s in enumerate(servers)}
    pid = {s: docker('inspect', '-f', '{{.State.Pid}}', f'{run}-s{i}') for i, s in enumerate(servers)}
    # The load generator: a container that stays, entered for each run.
    start('lg', a.bench, '--cpus', a.lgcpus, '-v', f'{work}/certs:/certs:ro', cmd=('/bench-backend', '0.0.0.0:9999'))
    def cpu(s):
        out = docker('exec', f'{run}-cg', 'sh', '-c', f'cat /cg/docker/{cid[s]}/cpu.stat 2>/dev/null || cat /cg/system.slice/docker-{cid[s]}.scope/cpu.stat')
        d = dict(l.split() for l in out.splitlines())
        return int(d['usage_usec']), int(d['user_usec']), int(d['system_usec'])
    def in_log(s, empty=False):
        # The images have no shell of their own: read from outside, with the
        # files that a full one was put aside as. (Emptied without `>`:
        # Linux lets not even root create over a file of others in /tmp.)
        log = f'/proc/{pid[s]}/root/tmp/access.log'
        then = f'; truncate -c -s 0 {log}; rm -f {log}.[0-9]*' if empty else ''
        return docker('exec', f'{run}-cg', 'sh', '-c', f'cat {log} {log}.[0-9]* 2>/dev/null | wc -l{then}')
    def anon(s):
        out = docker('exec', f'{run}-cg', 'sh', '-c', f'cat /cg/docker/{cid[s]}/memory.stat 2>/dev/null || cat /cg/system.slice/docker-{cid[s]}.scope/memory.stat')
        return next(int(l.split()[1]) for l in out.splitlines() if l.startswith('anon ')) / 1048576
    def load(s, sc, conns, secs, warm, extra=()):
        port, host, path, size, env = SCEN[sc]
        e = []
        for k, v in env.items():
            if k == 'TLS': e += ['-e', 'LOADGEN_TLS_CA=/certs/' + ('static/' if host == 'static.test' else '') + 'ca.pem']
            else: e += ['-e', f'{k}={v}']
        if size: e += ['-e', f'LOADGEN_EXPECT_BYTES={size}']
        for x in extra: e += ['-e', x]
        r = sp.run(['docker', 'exec', *e, f'{run}-lg', '/loadgen', f'{addr[s]}:{port}', host, path, str(conns), str(secs), str(warm)], capture_output=True, text=True, timeout=secs + warm + 60)
        try: return json.loads(r.stdout.strip().splitlines()[-1])
        except Exception: return {'error': (r.stdout + r.stderr)[-400:]}
    skip = lambda s, sc: (s.startswith('traefik') and not sc in ('minimal', 'short', '4k', '256k', 'stream', 'ws', 'h2app', 'h2app-256k', 'tls1', 'tls2', 'tls2-256k', 'tlsshort', 'zipjson', 'zippage', 'webjson', 'webpage')) or (s.startswith('caddy') and (sc.startswith('php') or sc in ('cached',)))
    for s in servers:
        for sc in want:
            if skip(s, sc): continue
            for _ in range(60):
                r = load(s, sc, 1, 1, 0)
                if r.get('errors') == 0 and r.get('requests', 0) > 0: break
                time.sleep(.3)
            else: raise SystemExit(f'{s} {sc}: not ready: {r}')
    rows = []
    out = f'{R}/bench/results/{datetime.date.today()}-gwab-{(a.tag + "-") if a.tag else ""}{run[4:]}.jsonl'
    f = open(out, 'w')
    # The configurations beside the numbers, so that a run can be repeated.
    os.makedirs(out.removesuffix('.jsonl') + '.run')
    for c in os.listdir(work):
        if c.endswith(('.json', '.conf', '.yml', '.caddy')): shutil.copy(f'{work}/{c}', out.removesuffix('.jsonl') + '.run/')
    f.write(json.dumps({'args': vars(a), 'images': {s: docker('inspect', '-f', '{{.Image}}', f'{run}-s{i}') for i, s in enumerate(servers)}, 'load': os.getloadavg()}) + '\n')
    random.seed()
    for r in range(1, a.rounds + 1):
        for sc in want:
            order = [s for s in servers if not skip(s, sc)]
            random.shuffle(order)
            for s in order:
                if a.access_log: before = int(in_log(s))
                u0 = cpu(s); res = load(s, sc, a.conns, a.secs, a.warm); u1 = cpu(s)
                n = res.get('requests', 0) + res.get('warmup_requests', 0)
                if a.access_log:
                    time.sleep(1.5)  # what is still buffered
                    res['logged'] = int(in_log(s, empty=True)) - before
                    if res['logged'] < n: res['errors'] = (res.get('errors') or 0) + n - res['logged']
                row = {'round': r, 'scenario': sc, 'server': s, 'rps': res.get('rps'), 'cpu': (u1[0] - u0[0]) / n if n else None, 'user': (u1[1] - u0[1]) / n if n else None,
                       'sys': (u1[2] - u0[2]) / n if n else None, 'busy': (u1[0] - u0[0]) / 1e6 / (a.secs + a.warm), 'anon': anon(s), 'load': os.getloadavg()[0], 'result': res}
                rows.append(row); f.write(json.dumps(row) + '\n'); f.flush()
    print(f'raw: {out}   load average {os.getloadavg()[0]:.0f}')
    med = lambda v: st.median(v) if v else float('nan')
    for sc in want:
        base = servers[0]
        print(f'\n{sc} ({a.conns} connections, {a.rounds} rounds)')
        for s in servers:
            me = [x for x in rows if x['scenario'] == sc and x['server'] == s and x['rps']]
            if not me: continue
            ref = {x['round']: x for x in rows if x['scenario'] == sc and x['server'] == base and x['rps']}
            pair = [(x['rps'] / ref[x['round']]['rps'], x['cpu'] / ref[x['round']]['cpu']) for x in me if x['round'] in ref]
            q = lambda k: med([x['result'].get(k) or 0 for x in me])
            err = sum((x['result'].get('errors') or 0) + (x['result'].get('timeouts') or 0) for x in me)
            wins = sum(p[0] > 1 for p in pair)
            p99 = q('p99_us') / 1000
            print(f"  {s:24} {med([x['rps'] for x in me]):9.0f}/s ({min(x['rps'] for x in me):.0f}-{max(x['rps'] for x in me):.0f})  cpu {med([x['cpu'] for x in me]):6.2f} us (user {med([x['user'] for x in me]):5.2f})  busy {med([x['busy'] for x in me]):4.2f}  p99 {p99:6.2f} ms  {med([x['anon'] for x in me]):5.1f} MiB"
                  + ('' if s == base else f"   x{med([p[0] for p in pair]):.3f} speed, x{med([p[1] for p in pair]):.3f} cpu, ahead {wins}/{len(pair)}") + (f'  FAILED {err}: not comparable' if err else ''))
finally:
    if not a.keep: cleanup()
