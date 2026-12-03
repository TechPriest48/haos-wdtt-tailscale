package core

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/url"
	"strings"
	"time"

	fhttp "github.com/bogdanfinn/fhttp"
	tlsclient "github.com/bogdanfinn/tls-client"
	"github.com/bogdanfinn/tls-client/profiles"
	"github.com/google/uuid"
)

const (
	vkCookieWebAppID   = "6287487"
	vkCookieAPIVersion = "5.280"
	vkCookieOKAppKey   = "CGMMEJLGDIHBABABA"
	vkCookieOKBase     = "https://calls.okcdn.ru"
)

// getVKCredsViaVKCookiePath obtains TURN credentials using an authenticated VK
// web session. The cookie is sent only to login.vk.ru / api.vk.ru; OK CDN receives
// the short-lived call auth token, never the VK session cookie.
func getVKCredsViaVKCookiePath(ctx context.Context, link string, streamID int, cookie string) (string, string, []string, error) {
	if err := validateVKCookie(cookie); err != nil {
		return "", "", nil, err
	}

	client, err := tlsclient.NewHttpClient(
		tlsclient.NewNoopLogger(),
		tlsclient.WithTimeoutSeconds(20),
		tlsclient.WithClientProfile(profiles.Chrome_146),
		tlsclient.WithCookieJar(tlsclient.NewCookieJar()),
	)
	if err != nil {
		return "", "", nil, fmt.Errorf("VK cookie auth: create TLS client: %w", err)
	}

	post := func(endpoint string, form url.Values, bearer string, withCookie bool) (map[string]interface{}, error) {
		u, parseErr := url.Parse(endpoint)
		if parseErr != nil || u.Scheme != "https" || u.Hostname() == "" {
			return nil, fmt.Errorf("VK cookie auth: invalid HTTPS endpoint")
		}
		if withCookie && !isVKCookieHost(u.Hostname()) {
			return nil, fmt.Errorf("VK cookie auth: refusing to send session cookie to untrusted host")
		}
		if !withCookie && !isOKCookieHost(u.Hostname()) {
			return nil, fmt.Errorf("VK cookie auth: refusing unauthenticated OK request to untrusted host")
		}

		req, reqErr := fhttp.NewRequestWithContext(ctx, "POST", endpoint, bytes.NewBufferString(form.Encode()))
		if reqErr != nil {
			return nil, fmt.Errorf("VK cookie auth: create request: %w", reqErr)
		}
		req.Header.Set("User-Agent", vkCallsProfile.UserAgent)
		req.Header.Set("Accept", "*/*")
		req.Header.Set("Accept-Language", "en-GB,en;q=0.9")
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Referer", "https://vk.ru/")
		if bearer != "" {
			req.Header.Set("Authorization", "Bearer "+bearer)
		}
		if withCookie {
			req.Header.Set("Cookie", cookie)
		}

		resp, doErr := client.Do(req)
		if doErr != nil {
			return nil, fmt.Errorf("VK cookie auth: request failed: %w", doErr)
		}
		defer resp.Body.Close()
		body, readErr := io.ReadAll(resp.Body)
		if readErr != nil {
			return nil, fmt.Errorf("VK cookie auth: read response: %w", readErr)
		}
		var payload map[string]interface{}
		if jsonErr := json.Unmarshal(body, &payload); jsonErr != nil {
			return nil, fmt.Errorf("VK cookie auth: invalid JSON response (HTTP %d)", resp.StatusCode)
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return nil, fmt.Errorf("VK cookie auth: HTTP %d from %s", resp.StatusCode, u.Hostname())
		}
		return payload, nil
	}

	// 1. Exchange the browser session for a web application access token.
	web, err := post(
		"https://login.vk.ru/?act=web_token",
		url.Values{"version": {"1"}, "app_id": {vkCookieWebAppID}},
		"",
		true,
	)
	if err != nil {
		return "", "", nil, fmt.Errorf("VK_COOKIE_AUTH web_token: %w", err)
	}
	webToken, err := extractVKCallsStr(web, "data", "access_token")
	if err != nil || webToken == "" {
		return "", "", nil, errors.New("VK_COOKIE_REJECTED: VK web session was not accepted; sign in again and replace the session cookie")
	}
	if err := vkCookieDelay(ctx); err != nil {
		return "", "", nil, err
	}

	// 2. Read the OK application key. This endpoint is optional; the known
	// default is retained as a fallback if VK does not return the setting.
	appKey := vkCookieOKAppKey
	settings, settingsErr := post(
		"https://api.vk.ru/method/calls.getSettings",
		url.Values{"v": {vkCookieAPIVersion}},
		webToken,
		true,
	)
	if settingsErr == nil {
		if apiErr := vkCallsAPIError(settings); apiErr != nil {
			var authErr *vkCallsVKAPIError
			if errors.As(apiErr, &authErr) && authErr.Code == 5 {
				return "", "", nil, errors.New("VK_COOKIE_REJECTED: VK rejected the web session; sign in again")
			}
		} else if key, keyErr := extractVKCallsStr(settings, "response", "settings", "public_key"); keyErr == nil && key != "" {
			appKey = key
		} else if key, keyErr := extractVKCallsStr(settings, "response", "public_key"); keyErr == nil && key != "" {
			appKey = key
		}
	}
	if err := vkCookieDelay(ctx); err != nil {
		return "", "", nil, err
	}

	// 3. Obtain the short-lived authenticated call token and OK API base URL.
	call, err := post(
		"https://api.vk.ru/method/messages.getCallToken",
		url.Values{"v": {vkCookieAPIVersion}, "env": {"production"}},
		webToken,
		true,
	)
	if err != nil {
		return "", "", nil, fmt.Errorf("messages.getCallToken: %w", err)
	}
	if apiErr := vkCallsAPIError(call); apiErr != nil {
		var authErr *vkCallsVKAPIError
		if errors.As(apiErr, &authErr) && authErr.Code == 5 {
			return "", "", nil, errors.New("VK_COOKIE_REJECTED: VK rejected the web session; sign in again")
		}
		return "", "", nil, fmt.Errorf("messages.getCallToken: %w", apiErr)
	}
	callToken, err := extractVKCallsStr(call, "response", "token")
	if err != nil || callToken == "" {
		return "", "", nil, errors.New("messages.getCallToken: VK returned no call token")
	}
	okEndpoint := vkCookieOKEndpointFromBase(mustVKCallsString(call, "response", "api_base_url"))

	if err := vkCookieDelay(ctx); err != nil {
		return "", "", nil, err
	}

	// 4. Start an OK CDN session using the call token. The VK cookie is
	// deliberately not attached to this request.
	sessionData, err := json.Marshal(map[string]interface{}{
		"version":        3,
		"device_id":      uuid.New().String(),
		"client_version": "1.1",
		"client_type":    "SDK_JS",
		"auth_token":     callToken,
	})
	if err != nil {
		return "", "", nil, fmt.Errorf("auth.anonymLogin: encode session data: %w", err)
	}
	login, err := post(
		okEndpoint,
		url.Values{
			"method":          {"auth.anonymLogin"},
			"application_key": {appKey},
			"format":          {"JSON"},
			"session_data":    {string(sessionData)},
		},
		"",
		false,
	)
	if err != nil {
		return "", "", nil, fmt.Errorf("auth.anonymLogin: %w", err)
	}
	if okErr := vkCallsOKError(login); okErr != nil {
		return "", "", nil, fmt.Errorf("auth.anonymLogin: %w", okErr)
	}
	sessionKey, err := extractVKCallsStr(login, "session_key")
	if err != nil || sessionKey == "" {
		return "", "", nil, errors.New("auth.anonymLogin: OK CDN returned no session key")
	}

	if err := vkCookieDelay(ctx); err != nil {
		return "", "", nil, err
	}

	// 5. Join the call as the authenticated VK account and read TURN credentials.
	joined, err := post(
		okEndpoint,
		url.Values{
			"method":          {"vchat.joinConversationByLink"},
			"session_key":     {sessionKey},
			"application_key": {appKey},
			"format":          {"JSON"},
			"joinLink":        {link},
			"isVideo":         {"false"},
			"isAudio":         {"false"},
			"protocolVersion": {"5"},
			"capabilities":    {"2F7F"},
		},
		"",
		false,
	)
	if err != nil {
		return "", "", nil, fmt.Errorf("vchat.joinConversationByLink: %w", err)
	}
	if okErr := vkCallsOKError(joined); okErr != nil {
		return "", "", nil, fmt.Errorf("vchat.joinConversationByLink: %w", okErr)
	}
	user, err := extractVKCallsStr(joined, "turn_server", "username")
	if err != nil || user == "" {
		return "", "", nil, errors.New("vchat.joinConversationByLink: no TURN username")
	}
	pass, err := extractVKCallsStr(joined, "turn_server", "credential")
	if err != nil || pass == "" {
		return "", "", nil, errors.New("vchat.joinConversationByLink: no TURN credential")
	}
	addrs := parseVKCallsTURNAddresses(joined)
	if len(addrs) == 0 {
		return "", "", nil, errors.New("vchat.joinConversationByLink: no TURN server addresses")
	}
	log.Printf("[STREAM %d] [VK Auth] Cookie session accepted; TURN urls=%d", streamID, len(addrs))
	return user, pass, addrs, nil
}

func validateVKCookie(cookie string) error {
	if len(cookie) > 8192 {
		return errors.New("invalid VK session cookie: excessive length")
	}
	for _, r := range cookie {
		if r < 0x20 || r == 0x7f {
			return errors.New("invalid VK session cookie: header control characters are not allowed")
		}
	}
	found := false
	for _, part := range strings.Split(cookie, ";") {
		name, value, ok := strings.Cut(strings.TrimSpace(part), "=")
		if !ok || strings.TrimSpace(name) == "" {
			continue
		}
		name = strings.TrimSpace(name)
		value = strings.TrimSpace(value)
		if name == "remixsid" && value != "" {
			found = true
		}
		for _, r := range name {
			if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' || r == '-') {
				return errors.New("invalid VK session cookie: invalid cookie name")
			}
		}
	}
	if !found {
		return errors.New("VK_COOKIE_REJECTED: cookie has no remixsid value; sign in to VK and copy the session cookie")
	}
	return nil
}

func isVKCookieHost(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	return host == "login.vk.ru" || host == "api.vk.ru"
}

func isOKCookieHost(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	for _, suffix := range []string{"okcdn.ru", "ok.ru", "mycdn.me"} {
		if host == suffix || strings.HasSuffix(host, "."+suffix) {
			return true
		}
	}
	return false
}

func vkCookieOKEndpointFromBase(base string) string {
	u, err := url.Parse(strings.TrimSpace(base))
	if err != nil || u.Scheme != "https" || !isOKCookieHost(u.Hostname()) {
		return vkCookieOKBase + "/fb.do"
	}
	u.User = nil
	path := strings.TrimRight(u.Path, "/")
	if !strings.HasSuffix(path, "/fb.do") {
		path += "/fb.do"
	}
	u.Path = path
	u.RawQuery = ""
	u.Fragment = ""
	return u.String()
}

func mustVKCallsString(payload map[string]interface{}, keys ...string) string {
	value, err := extractVKCallsStr(payload, keys...)
	if err != nil {
		return ""
	}
	return value
}

func vkCookieDelay(ctx context.Context) error {
	timer := time.NewTimer(150 * time.Millisecond)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
