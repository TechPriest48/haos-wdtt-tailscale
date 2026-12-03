# VK cookie authentication (experimental)

## Why it exists

On 2026-12-02, community reports reproduced VK API error 9005
("Call requires auth: anonymous calls are disabled") for calls that previously
worked through the anonymous TURN credential flow. The call's "allow anonymous
join" switch did not change the result. This add-on therefore supports an
optional authenticated web-session path. This is a community-reproduced
workaround, not an official VK-supported API.

## Configure

1. Sign in to vk.ru in a desktop browser.
2. In the browser's cookie/site-storage viewer, copy remixsid from the .vk.ru
   domain and p from login.vk.ru.
3. In the add-on Ingress panel, open "Деплой → Сессия аккаунта VK".
4. Enter the pair as remixsid=VALUE; p=VALUE and save.
5. The configured cookie-auth path takes precedence over both VKCalls and
   Legacy anonymous modes.

Do not paste the cookie into chat, screenshots, issue trackers, shell history,
or public Git repositories. It is equivalent to an account session. Use a
separate VK account, not the primary account: its identity is visible to call
participants and VK may restrict it.

## Handling and security

- The panel does not return the cookie from its settings API. The input is
  cleared after saving; a blank input leaves the previously stored value intact.
  Use **Удалить сохранённую сессию VK** to explicitly remove it without changing
  the WDTT password, VK call hashes or routing settings.
- Web UI override storage is created with mode 0600. The cookie is not written
  to the UCI config file or normal diagnostic messages.
- The controller passes it to the child process in FREETURN_VK_COOKIE.
- The Go code only attaches the cookie to HTTPS requests for login.vk.ru,
  api.vk.ru, and other allow-listed VK domains. It never attaches the cookie
  to OK CDN requests; the OK CDN receives only the short-lived call token.
- Protect Home Assistant backups and the HAOS host. Backups and privileged host
  access may expose add-on secrets.
- If VK rejects or expires the session, logs show VK_COOKIE_REJECTED. Sign in
  again and replace the cookie in the panel. Never add the cookie to logs.

This feature is experimental. It has not yet been verified against the user's
live VK account, HAOS add-on image, TURN relay, WireGuard tunnel or Tailscale
policy route. Keep CloudPub/local LAN access available until end-to-end tests
pass.
