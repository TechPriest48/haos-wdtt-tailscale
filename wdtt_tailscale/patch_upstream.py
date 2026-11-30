"""Fail-closed patches for the pinned upstream wdttd source."""
from __future__ import annotations

import pathlib
import re
import sys


def patch(path: pathlib.Path) -> None:
    src = path.read_text(encoding="utf-8")
    matcher = re.compile(
        r"(\tvar routes \[\]string\n)"
        r"(\tgw, uplinkDev := gatewayForUplink\(uplinkIface\)\n.*?)"
        r"(?=\t// full —|\tif mode == ModeFull \{)",
        re.DOTALL,
    )

    def fix(match: re.Match[str]) -> str:
        statements = match.group(2)
        return (
            match.group(1)
            + "\tif mode != ModeExternal {\n"
            + "".join("\t" + line for line in statements.splitlines(keepends=True))
            + "\t}\n"
        )

    changed, count = matcher.subn(fix, src)
    if count != 2:
        raise SystemExit(
            f"FAIL CLOSED: expected exactly 2 upstream bypass route sections, found {count}"
        )
    if changed.count("if mode != ModeExternal {") != 2:
        raise SystemExit("FAIL CLOSED: unguarded routing code")

    path.write_text(changed, encoding="utf-8")


TURN_AUTH_TEST = '''
func TestIsTURNAllocateUnauthorized(t *testing.T) {
    tests := []struct {
        name string
        err  string
        want bool
    }{
        {
            name: "actual TURN Allocate 401",
            err:  "TURN Allocate: Allocate error response (error 401: Unauthorized)",
            want: true,
        },
        {
            name: "TURN Allocate 401 Unauthorized",
            err:  "TURN Allocate: 401 Unauthorized",
            want: true,
        },
        {
            name: "VK API 401 is not TURN error",
            err:  "VK API error: error 401: Unauthorized",
            want: false,
        },
        {
            name: "TURN Listen 401 is not Allocate error",
            err:  "TURN Listen: error 401: Unauthorized",
            want: false,
        },
        {
            name: "TURN Allocate 403 is not 401",
            err:  "TURN Allocate: error 403: Forbidden",
            want: false,
        },
        {
            name: "unauthorized without status code",
            err:  "TURN Allocate: Unauthorized",
            want: false,
        },
    }

    for _, tt := range tests {
        t.Run(tt.name, func(t *testing.T) {
            if got := isTURNAllocateUnauthorized(tt.err); got != tt.want {
                t.Errorf("isTURNAllocateUnauthorized(%q) = %v, want %v",
                    tt.err, got, tt.want)
            }
        })
    }
}
'''


def patch_turn_auth(group_path: pathlib.Path, test_path: pathlib.Path) -> None:
    group_src = group_path.read_text(encoding="utf-8")
    test_src = test_path.read_text(encoding="utf-8")

    if "func isTURNAllocateUnauthorized(" in group_src:
        raise SystemExit("FAIL CLOSED: TURN auth helper already exists")
    if "func TestIsTURNAllocateUnauthorized(" in test_src:
        raise SystemExit("FAIL CLOSED: TURN auth test already exists")
    if group_src.count("func WorkerGroup(") != 1:
        raise SystemExit("FAIL CLOSED: expected exactly one WorkerGroup declaration")
    if '"strings"' not in group_src:
        raise SystemExit('FAIL CLOSED: upstream group.go no longer imports "strings"')
    if not test_src.startswith("package core\n") or '"testing"' not in test_src:
        raise SystemExit("FAIL CLOSED: unexpected upstream group_test.go structure")

    matcher = re.compile(
        r'(?m)^(\t+)turnAllocAttrMissing := strings\.Contains\(errStrLower, "turn allocate"\) &&\n'
        r'\1\tstrings\.Contains\(errStrLower, "attribute not found"\)\n'
        r'\1turnCredRefreshNeeded := turnAllocAttrMissing \|\|\n'
    )
    matches = list(matcher.finditer(group_src))
    if len(matches) != 1:
        raise SystemExit(
            f"FAIL CLOSED: expected exactly one TURN refresh condition, found {len(matches)}"
        )

    indent = matches[0].group(1)
    replacement = (
        f'{indent}turnAllocAttrMissing := strings.Contains(errStrLower, "turn allocate") &&\n'
        f'{indent}\tstrings.Contains(errStrLower, "attribute not found")\n'
        f'{indent}turnAllocUnauthorized := isTURNAllocateUnauthorized(errStr)\n'
        f'{indent}turnCredRefreshNeeded := turnAllocAttrMissing ||\n'
        f'{indent}\tturnAllocUnauthorized ||\n'
    )
    changed_group = (
        group_src[:matches[0].start()]
        + replacement
        + group_src[matches[0].end():]
    )

    helper = '''
// isTURNAllocateUnauthorized identifies a 401 response from TURN Allocate.
// Other 401 errors, including VK API errors, must not trigger TURN refresh.
func isTURNAllocateUnauthorized(errStr string) bool {
    lower := strings.ToLower(errStr)
    return strings.Contains(lower, "turn allocate") &&
        (strings.Contains(lower, "error 401") ||
            strings.Contains(lower, "401 unauthorized"))
}

'''
    changed_group = changed_group.replace(
        "func WorkerGroup(",
        helper + "func WorkerGroup(",
        1,
    )

    changed_tests = test_src.rstrip() + "\n\n" + TURN_AUTH_TEST.strip() + "\n"

    if changed_group.count("turnAllocUnauthorized := isTURNAllocateUnauthorized(errStr)") != 1:
        raise SystemExit("FAIL CLOSED: TURN auth refresh condition was not inserted exactly once")

    # Write only after all structural checks have succeeded.
    group_path.write_text(changed_group, encoding="utf-8")
    test_path.write_text(changed_tests, encoding="utf-8")


if __name__ == "__main__":
    if len(sys.argv) != 4:
        raise SystemExit(
            "Usage: patch_upstream.py <openwrt.go> <group.go> <group_test.go>"
        )

    patch(pathlib.Path(sys.argv[1]))
    patch_turn_auth(pathlib.Path(sys.argv[2]), pathlib.Path(sys.argv[3]))
