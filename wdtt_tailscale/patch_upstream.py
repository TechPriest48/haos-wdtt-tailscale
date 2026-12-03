"""Fail-closed patch: external wdttd MUST NOT modify Linux main route table.

This project is a HAOS client. The parent upstream OpenWrt implementation
installs bypass routes for TURN, VK and DNS even when routing_mode=external;
those routes must be handled by the HAOS normal route instead.
"""
from __future__ import annotations
import pathlib
import re
import sys


def patch(path: pathlib.Path, cookie_source: pathlib.Path | None = None,
          cookie_test_source: pathlib.Path | None = None) -> None:
    src = path.read_text(encoding='utf-8')
    matcher = re.compile(
        r'(\tvar routes \[\]string\n)'
        r'(\tgw, uplinkDev := gatewayForUplink\(uplinkIface\)\n.*?)'
        r'(?=\t// full —|\tif mode == ModeFull \{)',
        re.DOTALL,
    )
    def fix(match: re.Match[str]) -> str:
        # Keep the OpenWrt implementation intact for full/selective modes,
        # but leave main table completely untouched in external mode.
        statements = match.group(2)
        return match.group(1) + '\tif mode != ModeExternal {\n' + ''.join('\t'+s for s in statements.splitlines(keepends=True)) + '\t}\n'
    changed, count = matcher.subn(fix, src)
    if count != 2:
        raise SystemExit(f'FAIL CLOSED: expected exactly 2 upstream bypass route sections, found {count}')
    if changed.count('if mode != ModeExternal {') != 2:
        raise SystemExit('FAIL CLOSED: unguarded routing code')
    path.write_text(changed, encoding='utf-8')

    if cookie_source is not None:
        # Select cookie-auth before the VKCalls/legacy branch so a rejected
        # browser session never falls back to the now-disabled anonymous flow.
        src_path = path.parents[2] / "core" / "creds.go"
        go_src = src_path.read_text(encoding='utf-8')
        needle = (
            'func fetchVkCreds(ctx context.Context, link string, streamID int, captchaResultChan chan string, getCaptchaMode func() string, getVKAuthMode func() string, emitCaptchaRequest func(mode, redirectURI, sessionToken string)) (string, string, []string, error) {\n'
            '\tif time.Now().Unix() < globalCaptchaLockout.Load() {'
        )
        replacement = (
            'func fetchVkCreds(ctx context.Context, link string, streamID int, captchaResultChan chan string, getCaptchaMode func() string, getVKAuthMode func() string, emitCaptchaRequest func(mode, redirectURI, sessionToken string)) (string, string, []string, error) {\n'
            '\tif cookie := strings.TrimSpace(os.Getenv("FREETURN_VK_COOKIE")); cookie != "" {\n'
            '\t\treturn getVKCredsViaVKCookiePath(ctx, link, streamID, cookie)\n'
            '\t}\n'
            '\tif time.Now().Unix() < globalCaptchaLockout.Load() {'
        )
        if go_src.count(needle) != 1:
            raise SystemExit("FAIL CLOSED: VK credential entry point changed; refusing cookie-auth injection")
        src_path.write_text(go_src.replace(needle, replacement, 1), encoding='utf-8')
        cookie_target = src_path.with_name("creds_vkcookie.go")
        cookie_target.write_text(cookie_source.read_text(encoding='utf-8'), encoding='utf-8')
        if cookie_test_source is not None:
            test_target = src_path.with_name("creds_vkcookie_test.go")
            test_target.write_text(cookie_test_source.read_text(encoding='utf-8'), encoding='utf-8')


if __name__ == '__main__':
    if len(sys.argv) not in (2, 3, 4):
        raise SystemExit("usage: patch_upstream.py <openwrt.go> [creds_vkcookie.go] [creds_vkcookie_test.go]")
    patch(
        pathlib.Path(sys.argv[1]),
        pathlib.Path(sys.argv[2]) if len(sys.argv) >= 3 else None,
        pathlib.Path(sys.argv[3]) if len(sys.argv) >= 4 else None,
    )
