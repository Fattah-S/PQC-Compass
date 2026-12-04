# Remediation playbook: Nile Example Bank

Where to change the crypto on each system, in four stages: **observe** (find clients that would break), **visibility** (make sure security monitoring survives PQC), **hybrid** (offer X25519MLKEM768 first with a classical fallback), **enforce** (PQC-only, optional).
Systems are listed highest risk first. Test every change in staging before production.

## Payments messaging gateway (`swift-gateway`): java

**Where to change it**

- JVM options of the service (e.g. JAVA_OPTS / systemd unit / setenv.sh)
- or code: SSLParameters.setNamedGroups(...)

**Prerequisites**

- JDK 27+ (JEP 527) enables X25519MLKEM768 by default for javax.net.ssl, unless jdk.tls.namedGroups overrides it. Older JDKs need a provider such as Bouncy Castle or a TLS-terminating proxy in front.

**Stage 1: See what is negotiated** (`observe`)

```
-Djavax.net.debug=ssl:handshake   # temporarily, on a test instance
```

Verify: `grep -i 'named group' in the debug output`

Move on when: You know which clients cannot do TLS 1.3 + ML-KEM, and each has an owner and an upgrade or exception.

**Stage 2: Security visibility review (before hybrid)** (`visibility`)

```
# Checklist - for every security tool that looks at this traffic:
# 1. Inline TLS inspection (NGFW, TLS-inspection proxy, WAF, load balancer that re-encrypts):
#    does its current firmware negotiate X25519MLKEM768 on BOTH sides? If not, it will strip PQC
#    (downgrade to classical) or drop the larger ClientHello. Get the vendor's PQC version and date.
# 2. Passive decryption (IDS/NDR fed the server private key, Wireshark with the key):
#    already fails with ECDHE (forward secrecy) and cannot work with ML-KEM. Do not plan around it.
# 3. Replace lost visibility with logging where TLS ends: reverse-proxy / server access logs
#    (protocol, cipher, group, SNI), endpoint/EDR telemetry, or an authorised inline proxy that supports PQC.
# 4. Decrypt mirroring: if IDS/NDR need cleartext, take it from the inline inspection device's decrypt
#    mirror port (never by handing them server private keys).
# 5. No inspection at all? The NGFW's IPS/AV/app-control then misses this traffic. Decide with legal/privacy
#    whether to inspect (with a PQC-capable device) or rely on termination-point and endpoint logs.
# Record the result in the inventory: tls_inspection: {mode: none|inline|passive, pqc_support, decrypt_mirror}
```

Verify: `Test a hybrid handshake through each inline device in staging; confirm the IDS/SIEM still gets the fields it needs.`

Move on when: Every inspection point supports ML-KEM or has a replacement visibility source, signed off by the SOC.

**Stage 3: Upgrade to JDK 27+ and keep a classical fallback** (`hybrid`)

```
-Djdk.tls.namedGroups=X25519MLKEM768,x25519,secp256r1
```

Verify: `Remove any older jdk.tls.namedGroups override that omits X25519MLKEM768`

Move on when: Most handshakes negotiate X25519MLKEM768 and no client broke.

**Stage 4: PQC-only (optional)** (`enforce`)

```
-Djdk.tls.namedGroups=X25519MLKEM768,SecP256r1MLKEM768
-Djdk.tls.server.protocols=TLSv1.3
```

Verify: `Restart and test old clients`

Move on when: Legacy share is ~0 for a full business cycle (month-end, batch jobs, partners).

**Notes**

- Hybrid keeps a classical fallback, so clients without ML-KEM still connect (they stay exposed to harvest-now-decrypt-later until they upgrade).
- The hybrid ClientHello is ~1 KB larger: test load balancers, WAFs and TLS-inspection proxies in the path.

## Online banking portal (`online-banking`): nginx

**Where to change it**

- /etc/nginx/nginx.conf (http{} block, all sites)
- or /etc/nginx/sites-enabled/<site> (server{} block)

**Prerequisites**

- nginx built against OpenSSL 3.5+: `nginx -V 2>&1 | grep 'built with'` (Debian 13, RHEL 9.8/10, Alpine 3.22 ship it; Ubuntu 24.04 / Debian 12 ship OpenSSL 3.0 and need a newer build).

**Stage 1: Log what clients negotiate** (`observe`)

```
log_format tls '$remote_addr $ssl_protocol $ssl_cipher $ssl_curve "$http_user_agent"';
access_log /var/log/nginx/tls.log tls;
```

Verify: `awk '{print $2, $4}' /var/log/nginx/tls.log | sort | uniq -c | sort -rn`

Move on when: You know which clients cannot do TLS 1.3 + ML-KEM, and each has an owner and an upgrade or exception.

**Stage 2: Security visibility review (before hybrid)** (`visibility`)

```
# Checklist - for every security tool that looks at this traffic:
# 1. Inline TLS inspection (NGFW, TLS-inspection proxy, WAF, load balancer that re-encrypts):
#    does its current firmware negotiate X25519MLKEM768 on BOTH sides? If not, it will strip PQC
#    (downgrade to classical) or drop the larger ClientHello. Get the vendor's PQC version and date.
# 2. Passive decryption (IDS/NDR fed the server private key, Wireshark with the key):
#    already fails with ECDHE (forward secrecy) and cannot work with ML-KEM. Do not plan around it.
# 3. Replace lost visibility with logging where TLS ends: reverse-proxy / server access logs
#    (protocol, cipher, group, SNI), endpoint/EDR telemetry, or an authorised inline proxy that supports PQC.
# 4. Decrypt mirroring: if IDS/NDR need cleartext, take it from the inline inspection device's decrypt
#    mirror port (never by handing them server private keys).
# 5. No inspection at all? The NGFW's IPS/AV/app-control then misses this traffic. Decide with legal/privacy
#    whether to inspect (with a PQC-capable device) or rely on termination-point and endpoint logs.
# Record the result in the inventory: tls_inspection: {mode: none|inline|passive, pqc_support, decrypt_mirror}
```

Verify: `Test a hybrid handshake through each inline device in staging; confirm the IDS/SIEM still gets the fields it needs.`

Move on when: Every inspection point supports ML-KEM or has a replacement visibility source, signed off by the SOC.

**Stage 3: Offer hybrid ML-KEM first, keep classical fallback** (`hybrid`)

```
ssl_protocols TLSv1.2 TLSv1.3;
ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;
ssl_ciphers ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256;
ssl_prefer_server_ciphers off;
```

Verify:

```
nginx -t && systemctl reload nginx
openssl s_client -connect HOST:443 -tls1_3 -groups X25519MLKEM768 </dev/null 2>/dev/null | grep -i 'group'
```

Move on when: Most handshakes negotiate X25519MLKEM768 and no client broke.

**Stage 4: PQC-only (optional)** (`enforce`)

```
ssl_protocols TLSv1.3;
ssl_ecdh_curve X25519MLKEM768:SecP256r1MLKEM768;
```

Verify: `nginx -t && systemctl reload nginx`

Move on when: Legacy share is ~0 for a full business cycle (month-end, batch jobs, partners).

**Notes**

- An explicit classical-only ssl_ecdh_curve (e.g. X25519:prime256v1) silently disables the hybrid on OpenSSL 3.5+.
- One unknown group name makes nginx refuse to start: always run `nginx -t`.
- On OpenSSL 3.5+ leaving ssl_ecdh_curve unset already offers X25519MLKEM768 by default.
- Hybrid keeps a classical fallback, so clients without ML-KEM still connect (they stay exposed to harvest-now-decrypt-later until they upgrade).
- The hybrid ClientHello is ~1 KB larger: test load balancers, WAFs and TLS-inspection proxies in the path.
- Fix first: TLS 1.1 is offered. Disable TLS 1.1; allow only TLS 1.2 and TLS 1.3.
- Fix first: TLS 1.3 is not offered, so hybrid ML-KEM cannot be negotiated. Enable TLS 1.3 (required for US agencies by 2 Jan 2030).
- Fix first: No hybrid ML-KEM key-exchange group is offered. Offer X25519MLKEM768 first, with X25519 as fallback (see remediation playbook).
- Known legacy clients to handle in the observe stage: Branch kiosks on Windows Embedded (TLS 1.1).

## Branch site-to-site VPN (`branch-vpn`): appliance

**Where to change it**

- Vendor management console / firmware

**Prerequisites**

- A vendor release that supports TLS 1.3 hybrid ML-KEM (or IKEv2 + ML-KEM). Check the CISA PQC product-categories list.

**Stage 1: Inventory clients and ask the vendor** (`observe`)

```
# no config change
```

Verify: `Get the vendor's PQC roadmap in writing (version and date)`

Move on when: You know which clients cannot do TLS 1.3 + ML-KEM, and each has an owner and an upgrade or exception.

**Stage 2: Security visibility review (before hybrid)** (`visibility`)

```
# Checklist - for every security tool that looks at this traffic:
# 1. Inline TLS inspection (NGFW, TLS-inspection proxy, WAF, load balancer that re-encrypts):
#    does its current firmware negotiate X25519MLKEM768 on BOTH sides? If not, it will strip PQC
#    (downgrade to classical) or drop the larger ClientHello. Get the vendor's PQC version and date.
# 2. Passive decryption (IDS/NDR fed the server private key, Wireshark with the key):
#    already fails with ECDHE (forward secrecy) and cannot work with ML-KEM. Do not plan around it.
# 3. Replace lost visibility with logging where TLS ends: reverse-proxy / server access logs
#    (protocol, cipher, group, SNI), endpoint/EDR telemetry, or an authorised inline proxy that supports PQC.
# 4. Decrypt mirroring: if IDS/NDR need cleartext, take it from the inline inspection device's decrypt
#    mirror port (never by handing them server private keys).
# 5. No inspection at all? The NGFW's IPS/AV/app-control then misses this traffic. Decide with legal/privacy
#    whether to inspect (with a PQC-capable device) or rely on termination-point and endpoint logs.
# Record the result in the inventory: tls_inspection: {mode: none|inline|passive, pqc_support, decrypt_mirror}
```

Verify: `Test a hybrid handshake through each inline device in staging; confirm the IDS/SIEM still gets the fields it needs.`

Move on when: Every inspection point supports ML-KEM or has a replacement visibility source, signed off by the SOC.

**Stage 3: Upgrade firmware and enable the hybrid group** (`hybrid`)

```
# vendor-specific setting
```

Verify: `openssl s_client -connect HOST:443 -tls1_3 -groups X25519MLKEM768 </dev/null`

Move on when: Most handshakes negotiate X25519MLKEM768 and no client broke.

**Stage 4: PQC-only (optional)** (`enforce`)

```
# vendor-specific setting
```

Verify: `test old clients`

Move on when: Legacy share is ~0 for a full business cycle (month-end, batch jobs, partners).

**Notes**

- If no release is planned, apply interim protection and budget replacement.
- Hybrid keeps a classical fallback, so clients without ML-KEM still connect (they stay exposed to harvest-now-decrypt-later until they upgrade).
- The hybrid ClientHello is ~1 KB larger: test load balancers, WAFs and TLS-inspection proxies in the path.
- Interim option while ML-KEM is not available on both peers: mix a post-quantum preshared key (PPK, RFC 8784) into IKEv2 if the VPN supports it; record it as key_exchange `<group>+PPK`.
- Inventory says this hardware cannot do PQC: see the hardware replacement plan in roadmap.md.

## Mobile app API gateway (`mobile-api`): haproxy

**Where to change it**

- /etc/haproxy/haproxy.cfg (bind line of the TLS frontend)

**Prerequisites**

- HAProxy built against OpenSSL 3.5+ (`haproxy -vv | grep -i openssl`).

**Stage 1: Log what clients negotiate** (`observe`)

```
log-format "%ci %sslv %sslc %{+Q}[capture.req.hdr(0)]"
http-request capture req.hdr(User-Agent) len 120
```

Verify: `grep -o 'TLSv1\.[0-3] [A-Z0-9_-]*' /var/log/haproxy.log | sort | uniq -c`

Move on when: You know which clients cannot do TLS 1.3 + ML-KEM, and each has an owner and an upgrade or exception.

**Stage 2: Security visibility review (before hybrid)** (`visibility`)

```
# Checklist - for every security tool that looks at this traffic:
# 1. Inline TLS inspection (NGFW, TLS-inspection proxy, WAF, load balancer that re-encrypts):
#    does its current firmware negotiate X25519MLKEM768 on BOTH sides? If not, it will strip PQC
#    (downgrade to classical) or drop the larger ClientHello. Get the vendor's PQC version and date.
# 2. Passive decryption (IDS/NDR fed the server private key, Wireshark with the key):
#    already fails with ECDHE (forward secrecy) and cannot work with ML-KEM. Do not plan around it.
# 3. Replace lost visibility with logging where TLS ends: reverse-proxy / server access logs
#    (protocol, cipher, group, SNI), endpoint/EDR telemetry, or an authorised inline proxy that supports PQC.
# 4. Decrypt mirroring: if IDS/NDR need cleartext, take it from the inline inspection device's decrypt
#    mirror port (never by handing them server private keys).
# 5. No inspection at all? The NGFW's IPS/AV/app-control then misses this traffic. Decide with legal/privacy
#    whether to inspect (with a PQC-capable device) or rely on termination-point and endpoint logs.
# Record the result in the inventory: tls_inspection: {mode: none|inline|passive, pqc_support, decrypt_mirror}
```

Verify: `Test a hybrid handshake through each inline device in staging; confirm the IDS/SIEM still gets the fields it needs.`

Move on when: Every inspection point supports ML-KEM or has a replacement visibility source, signed off by the SOC.

**Stage 3: Offer hybrid ML-KEM first, keep classical fallback** (`hybrid`)

```
bind :443 ssl crt /etc/haproxy/site.pem ssl-min-ver TLSv1.2 curves X25519MLKEM768:X25519:P-256 ciphers ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256
```

Verify: `haproxy -c -f /etc/haproxy/haproxy.cfg && systemctl reload haproxy`

Move on when: Most handshakes negotiate X25519MLKEM768 and no client broke.

**Stage 4: PQC-only (optional)** (`enforce`)

```
bind :443 ssl crt /etc/haproxy/site.pem ssl-min-ver TLSv1.3 curves X25519MLKEM768:SecP256r1MLKEM768
```

Verify: `haproxy -c -f /etc/haproxy/haproxy.cfg && systemctl reload haproxy`

Move on when: Legacy share is ~0 for a full business cycle (month-end, batch jobs, partners).

**Notes**

- Hybrid keeps a classical fallback, so clients without ML-KEM still connect (they stay exposed to harvest-now-decrypt-later until they upgrade).
- The hybrid ClientHello is ~1 KB larger: test load balancers, WAFs and TLS-inspection proxies in the path.

## Data-center MACsec links (`dc-macsec`): macsec

**Where to change it**

- Switch / router MACsec policy (cipher suite, MKA key source)
- RADIUS server for 802.1X EAP-TLS (e.g. FreeRADIUS mods-available/eap, tls-config tls-common)
- Supplicants (wpa_supplicant / OS 802.1X settings)

**Prerequisites**

- Data protection is symmetric: use GCM-AES-256 or GCM-AES-XPN-256.
- Static CAK (preshared, 256-bit) is already quantum-resistant; EAP-TLS-derived keys need EAP-TLS 1.3 (RFC 9190) with a hybrid ML-KEM group on the RADIUS server and supplicants (OpenSSL 3.5+ based, or vendor PQC release).

**Stage 1: Map how each link gets its keys** (`observe`)

```
# For each MACsec link: cipher suite, key source (static CAK vs 802.1X EAP-TLS), EAP-TLS version
```

Verify: `Switch 'show macsec' / MKA session output; RADIUS logs for TLS version`

Move on when: You know which clients cannot do TLS 1.3 + ML-KEM, and each has an owner and an upgrade or exception.

**Stage 2: Security visibility review (before hybrid)** (`visibility`)

```
# Checklist - for every security tool that looks at this traffic:
# 1. Inline TLS inspection (NGFW, TLS-inspection proxy, WAF, load balancer that re-encrypts):
#    does its current firmware negotiate X25519MLKEM768 on BOTH sides? If not, it will strip PQC
#    (downgrade to classical) or drop the larger ClientHello. Get the vendor's PQC version and date.
# 2. Passive decryption (IDS/NDR fed the server private key, Wireshark with the key):
#    already fails with ECDHE (forward secrecy) and cannot work with ML-KEM. Do not plan around it.
# 3. Replace lost visibility with logging where TLS ends: reverse-proxy / server access logs
#    (protocol, cipher, group, SNI), endpoint/EDR telemetry, or an authorised inline proxy that supports PQC.
# 4. Decrypt mirroring: if IDS/NDR need cleartext, take it from the inline inspection device's decrypt
#    mirror port (never by handing them server private keys).
# 5. No inspection at all? The NGFW's IPS/AV/app-control then misses this traffic. Decide with legal/privacy
#    whether to inspect (with a PQC-capable device) or rely on termination-point and endpoint logs.
# Record the result in the inventory: tls_inspection: {mode: none|inline|passive, pqc_support, decrypt_mirror}
```

Verify: `Test a hybrid handshake through each inline device in staging; confirm the IDS/SIEM still gets the fields it needs.`

Move on when: Every inspection point supports ML-KEM or has a replacement visibility source, signed off by the SOC.

**Stage 3: Strong cipher + PQ-safe key source** (`hybrid`)

```
cipher suite: GCM-AES-XPN-256
# 802.1X: FreeRADIUS eap { tls-config tls-common { tls_min_version = "1.2"  tls_max_version = "1.3" } }
# and let OpenSSL 3.5+ offer X25519MLKEM768 (remove any ecdh_curve that lists only classical curves)
# Interim for critical links that cannot do EAP-TLS 1.3 + ML-KEM: random 256-bit static CAK, rotated
```

Verify: `RADIUS debug (radiusd -X) shows TLS 1.3 and the negotiated group; MKA sessions up on GCM-AES-XPN-256`

Move on when: Most handshakes negotiate X25519MLKEM768 and no client broke.

**Stage 4: EAP-TLS 1.3 only** (`enforce`)

```
tls_min_version = "1.3"   # after all supplicants support it
```

Verify: `Re-authenticate a sample of old and new endpoints`

Move on when: Legacy share is ~0 for a full business cycle (month-end, batch jobs, partners).

**Notes**

- Check the switch vendor's PQC roadmap for MKA / EAP-TLS 1.3 with ML-KEM (several network vendors announce it for 2026); the exact FreeRADIUS settings depend on its version and OpenSSL build: verify on yours.
- Hybrid keeps a classical fallback, so clients without ML-KEM still connect (they stay exposed to harvest-now-decrypt-later until they upgrade).
- The hybrid ClientHello is ~1 KB larger: test load balancers, WAFs and TLS-inspection proxies in the path.

## Remote admin VPN (WireGuard) (`remote-access-wg`): wireguard

**Where to change it**

- /etc/wireguard/<interface>.conf, one [Peer] section per peer (both ends)

**Prerequisites**

- Any WireGuard version: the PresharedKey option is part of the protocol. For automatic post-quantum PSK rotation, Rosenpass (Classic McEliece + ML-KEM) runs next to WireGuard.

**Stage 1: List peers and check which already use a PSK** (`observe`)

```
wg show <interface> preshared-keys
```

Verify: `Peers showing '(none)' have no post-quantum protection`

Move on when: You know which clients cannot do TLS 1.3 + ML-KEM, and each has an owner and an upgrade or exception.

**Stage 2: Security visibility review (before hybrid)** (`visibility`)

```
# Checklist - for every security tool that looks at this traffic:
# 1. Inline TLS inspection (NGFW, TLS-inspection proxy, WAF, load balancer that re-encrypts):
#    does its current firmware negotiate X25519MLKEM768 on BOTH sides? If not, it will strip PQC
#    (downgrade to classical) or drop the larger ClientHello. Get the vendor's PQC version and date.
# 2. Passive decryption (IDS/NDR fed the server private key, Wireshark with the key):
#    already fails with ECDHE (forward secrecy) and cannot work with ML-KEM. Do not plan around it.
# 3. Replace lost visibility with logging where TLS ends: reverse-proxy / server access logs
#    (protocol, cipher, group, SNI), endpoint/EDR telemetry, or an authorised inline proxy that supports PQC.
# 4. Decrypt mirroring: if IDS/NDR need cleartext, take it from the inline inspection device's decrypt
#    mirror port (never by handing them server private keys).
# 5. No inspection at all? The NGFW's IPS/AV/app-control then misses this traffic. Decide with legal/privacy
#    whether to inspect (with a PQC-capable device) or rely on termination-point and endpoint logs.
# Record the result in the inventory: tls_inspection: {mode: none|inline|passive, pqc_support, decrypt_mirror}
```

Verify: `Test a hybrid handshake through each inline device in staging; confirm the IDS/SIEM still gets the fields it needs.`

Move on when: Every inspection point supports ML-KEM or has a replacement visibility source, signed off by the SOC.

**Stage 3: Add a random preshared key per peer (interim PQ protection)** (`hybrid`)

```
wg genpsk > peerA.psk            # 256-bit random, one per peer pair
[Peer]
PublicKey = <peer public key>
PresharedKey = <contents of peerA.psk>
```

Verify: `wg show <interface> preshared-keys   # every peer shows a key`

Move on when: Every peer has a unique PSK, distributed out-of-band, with a rotation owner.

**Stage 4: Automate rotation** (`enforce`)

```
Run Rosenpass (or an equivalent PQ key exchange) to rotate PresharedKey automatically
```

Verify: `Check the PSK changes on schedule`

Move on when: No static PSK older than the rotation period.

**Notes**

- No `platform` set for this system: showing wireguard. Add `platform:` to the inventory for exact steps.
- The PSK is mixed into the WireGuard handshake, so recorded traffic stays safe even if X25519 is broken, as long as the PSK itself was never exposed. Record it in the inventory as key_exchange `X25519+PSK`.
- Hybrid keeps a classical fallback, so clients without ML-KEM still connect (they stay exposed to harvest-now-decrypt-later until they upgrade).
- The hybrid ClientHello is ~1 KB larger: test load balancers, WAFs and TLS-inspection proxies in the path.

