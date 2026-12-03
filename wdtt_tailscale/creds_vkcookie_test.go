package core

import (
	"strings"
	"testing"
)

func TestValidateVKCookie(t *testing.T) {
	tests := []struct {
		name    string
		cookie  string
		wantErr bool
	}{
		{name: "remixsid and p", cookie: "remixsid=abc123; p=def456"},
		{name: "remixsid only", cookie: "remixsid=abc123"},
		{name: "missing remixsid", cookie: "p=def456", wantErr: true},
		{name: "header injection", cookie: "remixsid=abc\r\nX-Evil: yes", wantErr: true},
		{name: "tab control character", cookie: "remixsid=abc; p=def\tbad", wantErr: true},
		{name: "empty", cookie: "", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := validateVKCookie(tt.cookie)
			if (err != nil) != tt.wantErr {
				t.Fatalf("validateVKCookie() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestVKCookieHostAllowLists(t *testing.T) {
	for _, host := range []string{"login.vk.ru", "api.vk.ru"} {
		if !isVKCookieHost(host) {
			t.Errorf("expected VK host %q to be allowed", host)
		}
	}
	for _, host := range []string{"evilvk.ru", "vk.ru", "www.vk.com", "api.vk.ru.attacker.example", "calls.okcdn.ru"} {
		if isVKCookieHost(host) {
			t.Errorf("unexpected VK cookie host %q", host)
		}
	}
	for _, host := range []string{"calls.okcdn.ru", "api.ok.ru", "mycdn.me"} {
		if !isOKCookieHost(host) {
			t.Errorf("expected OK host %q to be allowed", host)
		}
	}
	for _, host := range []string{"evilokcdn.ru", "okcdn.ru.attacker.example", "api.vk.ru"} {
		if isOKCookieHost(host) {
			t.Errorf("unexpected OK host %q", host)
		}
	}
}

func TestVKCookieOKEndpointRejectsForeignBase(t *testing.T) {
	got := vkCookieOKEndpointFromBase("https://evil.example/fb.do")
	if got != vkCookieOKBase+"/fb.do" {
		t.Fatalf("unexpected endpoint %q", got)
	}
	got = vkCookieOKEndpointFromBase("https://calls.okcdn.ru")
	if !strings.HasPrefix(got, "https://calls.okcdn.ru/") || !strings.HasSuffix(got, "/fb.do") {
		t.Fatalf("unexpected OK endpoint %q", got)
	}
}
