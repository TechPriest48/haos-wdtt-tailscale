# Changelog

## 0.4.2 — VK authenticated call sessions (experimental)

- Add an optional private VK web-session cookie for authenticated TURN credential retrieval.
- Prefer cookie-auth before the VKCalls/legacy anonymous flows; do not fall back to anonymous auth when a cookie is configured.
- Send the VK session cookie only to allow-listed VK HTTPS hosts; OK CDN receives only the short-lived call token.
- Keep the cookie out of UCI, public settings responses, logs and Git; store UI overrides with mode 0600.
- Add Go tests for cookie validation and host allow-lists; run upstream Go tests and vet during the add-on image build.

**Not yet verified:** GitHub CI/Docker image build and live VK/HAOS/VPS operation. Use a separate VK account; its identity is visible in the call and VK may restrict it.

## 0.4.1 — security hotfix

- The web UI override file is now created with permissions 0600 **before** writing
  the WDTT password and VK hashes.
- Added a regression test for override file permissions (24 Python tests).
- Version bumped so HAOS can offer an update from 0.4.0.

## 0.4.0 — security and routing hardening (unverified on HAOS)

- Patch pinned upstream WDTT so `routing_mode=external` does not add any
  VK/TURN/DNS/VPS routes to the HAOS main routing table. Build fails closed
  if the patch no longer matches the upstream source.
- Treat route toggles as strict JSON booleans; enforce IPv6 fail-closed rule
  when routing is enabled. Prevent invalid numeric settings.
- Add throw routes in WDTT policy table for local IPv4 networks so marked
  LAN endpoints use regular host routing; never replace host default route.
- Track owned WireGuard interface across crashes; refuse takeover/deletion of
  unowned network interfaces.
- Bind privileged web panel to internal HAOS bridge (172.30.32.1) only, rather
  than all interfaces. Keep Supervisor ingress IP restrictions.
- Restore default AppArmor protection and drop unnecessary NET_RAW capability.
- Redact configured secrets in controller journal, and write both UCI config
  and web UI secret override files 0600 before persisting secret content.
- Add targeted unit tests for rejection paths, route separation, and recovery.

**Not yet passed:** live HAOS build, AppArmor permission check, VPS
handshake, Tailscale interoperation, forced power loss, full packet captures.
This remains EXPERIMENTAL and is not production-approved.
