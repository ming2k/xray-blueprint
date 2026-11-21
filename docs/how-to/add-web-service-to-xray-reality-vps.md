# How to Add an HTTPS Web Service to an Existing Xray REALITY VPS

A generic, field-tested recipe for deploying an HTTPS web application (static site, SPA, or reverse-proxied API backend) onto a VPS that is **already running Xray REALITY on port 443**, without breaking live proxy sessions or exposing internal services.

This is the inverse of [Share Port 443 with an Existing Website](share-port-443-with-a-website.md): here Xray owns `:443` first, and we introduce a layer-4 SNI demultiplexer (`nginx` `stream`) with zero-downtime staging and a 10-second rollback path.

---

## 1. Architecture Overview

```text
                       ┌── SNI = app.example.com ──▶ Nginx HTTP (127.0.0.1:8443, ssl + proxy_protocol + http2)
                       │                                  ├── Static Assets / SPA (/var/www/app)
Public :443 ──▶ Nginx ─┤                                  └── Reverse Proxy ──▶ App Backend (127.0.0.1:8080)
              (stream) │
                       └── default (REALITY / probes) ──▶ Xray REALITY (127.0.0.1:10443, acceptProxyProtocol)

Public :80  ──▶ Nginx HTTP (:80) ──▶ /.well-known/acme-challenge/ (acme.sh) & 301 HTTPS
```

### Key Design Properties
- **Proxied TCP & UDP stay intact**: VLESS + Vision + REALITY encapsulates both TCP and UDP client traffic inside a single TLS 1.3 TCP stream to `:443`. Once `ssl_preread` routes the `ClientHello` to Xray, all proxied TCP/UDP flows work identically to direct `:443` binding.
- **Unauthenticated probes fall through to `default`**: Random scanners and active probes without your web domain SNI go straight to Xray REALITY, preserving its `dest` camouflage behavior.
- **Keep domain & SNI strictly isolated**: Use a dedicated subdomain for your web service (`app.example.com`) and never mix it into Xray's `serverNames` or `dest`.
- **Build off-box on low-RAM VPS**: On 1 GiB RAM servers (0 swap), compile binaries and frontend bundles locally (e.g., inside a container matching the VPS's exact OS/GLIBC version) and deploy only the compiled artifacts under `systemd`.

---

## 2. Stage Without Touching Port 443 (Zero Risk)

Perform these steps while Xray continues serving `:443`:

1. **Install Nginx + stream module + ACME dependencies** (Debian/Ubuntu):
   ```sh
   apt-get update && apt-get install -y nginx libnginx-mod-stream curl socat cron
   ```
   Nginx starts on `:80` only and will not conflict with Xray on `:443`.

2. **Issue TLS certificate via `acme.sh` on `:80`**:
   Serve `/.well-known/acme-challenge/` on `:80` (with a `301` redirect to HTTPS for `/`), issue an EC-256 certificate, and install it with `--reloadcmd "systemctl reload nginx"`.

3. **Deploy backend & HTTP ingress on loopback**:
   - Bind the application backend to `127.0.0.1:8080` via `systemd` (never `0.0.0.0:8080` if Nginx is the sole ingress).
   - Configure Nginx HTTP ingress on `127.0.0.1:8443 ssl proxy_protocol` and `[::1]:8443 ssl proxy_protocol` with:
     ```nginx
     set_real_ip_from 127.0.0.1;
     set_real_ip_from ::1;
     real_ip_header proxy_protocol;
     port_in_redirect off;
     ```
   - Verify `nginx -t && systemctl reload nginx` and `ss -tulpn | grep 8443` before touching `:443`.

---

## 3. Atomic Cutover on Port 443 (With Rollback)

> [!WARNING]
> If your own SSH session traverses the Xray proxy on this VPS, restarting `xray-server` will briefly drop the TCP connection. Back up configs and validate syntax **before** restarting services.

1. **Back up working configs**:
   ```sh
   cp -a /etc/xray/config.json /etc/xray/config.json.bak
   cp -a /etc/nginx/nginx.conf /etc/nginx/nginx.conf.bak
   ```

2. **Update Xray inbound to loopback + `PROXY protocol`**:
   - Verify the active systemd unit name first (e.g., `xray-server.service` vs `xray.service`).
   - Change `inbounds[0]` to `"listen": "127.0.0.1"`, `"port": 10443`, and set `"acceptProxyProtocol": true` in `streamSettings.sockopt`.
   - **Xray 26.11.9+** supports `acceptProxyProtocol: true` directly on REALITY inbounds. (On older Xray 26.3.x / 26.10.x builds where `acceptProxyProtocol` fails on REALITY, use the extra `18443` loopback strip hop described in [Share Port 443 with an Existing Website](share-port-443-with-a-website.md#2-constraint-reality-cannot-consume-proxy-protocol)).
   - Validate with a `.json`-suffixed file (`xray run -test` rejects non-`.json` extensions like `.json.new`).

3. **Add `stream {}` to `/etc/nginx/nginx.conf` and cut over atomically**:
   ```nginx
   stream {
       map $ssl_preread_server_name $sni_upstream {
           app.example.com  127.0.0.1:8443;
           default          127.0.0.1:10443;
       }

       server {
           listen 443;
           listen [::]:443;
           ssl_preread on;
           proxy_protocol on;
           proxy_pass $sni_upstream;
       }
   }
   ```
   Test and switch in one command:
   ```sh
   nginx -t && systemctl restart xray-server && systemctl reload nginx
   ```

4. **10-Second Emergency Rollback** (via cloud VNC / serial console if proxy fails to reconnect):
   ```sh
   systemctl stop nginx
   cp /etc/xray/config.json.bak /etc/xray/config.json
   systemctl restart xray-server
   ```

---

## 4. Common Pitfalls & Fixes

| Symptom | Root Cause | Fix |
| :--- | :--- | :--- |
| **`301` redirects leak `:8443`** (`https://domain:8443/path/`) | Nginx `port_in_redirect` defaults to `on`, using the internal `8443` listener port on trailing-slash redirects. | Add `port_in_redirect off;` in the `server {}` block. |
| **Static files return `403 Forbidden`** | Archive extraction (`tar`) preserved local `0700` directory permissions; Nginx worker (`www-data`) cannot traverse. | Run `chown -R www-data:www-data /var/www/app && chmod -R a+rX /var/www/app`. |
| **Blank SPA page (only `index.html` loads, no JS chunks)** | Strict HTTP `Content-Security-Policy` header (`script-src 'self';`) overrides `<meta>` CSP and blocks framework-generated inline bootstrap scripts. | Include the build-time inline script `'sha256-...'` hash from `index.html` in Nginx's `script-src` header (update on each frontend rebuild). |
| **IP-restricted admin routes return `403` even through Xray** | Traffic proxied through the VPS arrives with the VPS's own public IP as `$remote_addr`, which loopback/RFC1918-only ACLs deny. | Allow the VPS's own public IP in your Nginx ACL snippet (only authenticated Xray clients can originate from it, turning Xray into your operator bastion). |
| **`unknown log format` or duplicate access log lines** | `nginx.conf` defines `access_log` before `include conf.d/*.conf;`, or defines a second `access_log` in `conf.d/`. | Define custom `log_format` directly in `/etc/nginx/nginx.conf` above `access_log`, not in `conf.d/`. |
