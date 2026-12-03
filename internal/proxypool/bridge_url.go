package proxypool

import (
	"errors"
	"net"
	"net/url"
	"strconv"
	"strings"
)

func bridgePort(scheme string) string {
	switch scheme {
	case "turn":
		return "3478"
	case "turns":
		return "5349"
	case "sstp":
		return "443"
	}
	return ""
}

// splitBridgeURL also accepts the opaque TURN URI syntax from RFC 7065.
func splitBridgeURL(raw string) (*url.URL, error) {
	scheme, rest, _ := strings.Cut(strings.TrimSpace(raw), ":")
	scheme = strings.ToLower(scheme)
	if bridgePort(scheme) == "" {
		return nil, nil
	}
	if (scheme == "turn" || scheme == "turns") && !strings.HasPrefix(rest, "//") {
		rest = "//" + rest
	}
	u, err := url.Parse(scheme + ":" + rest)
	if err != nil {
		return nil, errors.New("invalid TURN/SSTP proxy URL")
	}
	return u, nil
}

func normalizeBridgeURL(u *url.URL) (*url.URL, error) {
	if u.Hostname() == "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return nil, errors.New("TURN/SSTP proxy URL requires a host and permits no path or fragment")
	}
	port := u.Port()
	if port == "" {
		port = bridgePort(u.Scheme)
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 {
		return nil, errors.New("proxy port must be 1-65535")
	}

	query, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return nil, errors.New("invalid TURN/SSTP proxy query")
	}
	for key, values := range query {
		if len(values) != 1 || strings.TrimSpace(values[0]) == "" || strings.ContainsAny(values[0], "\x00\r\n") {
			return nil, errors.New("TURN/SSTP proxy options must have one nonempty value each")
		}
		switch key {
		case "username", "password", "realm":
			if u.Scheme == "sstp" {
				return nil, errors.New("SSTP does not support TURN query options")
			}
		case "transport":
			if u.Scheme == "sstp" || !strings.EqualFold(values[0], "tcp") {
				return nil, errors.New("TURN transport must be tcp")
			}
			query.Del(key)
		case "sni", "ca", "insecure":
			if u.Scheme == "turn" {
				return nil, errors.New("TLS options require turns:// or sstp://")
			}
			if key == "insecure" {
				switch values[0] {
				case "false":
					query.Del(key)
				case "true":
				default:
					return nil, errors.New("insecure must be true or false")
				}
			}
		case "mtu":
			mtu, err := strconv.Atoi(values[0])
			if u.Scheme != "sstp" || err != nil || mtu < 576 || mtu > 1400 {
				return nil, errors.New("mtu requires SSTP and must be 576-1400")
			}
			if mtu == 1400 {
				query.Del(key)
			} else {
				query.Set(key, strconv.Itoa(mtu))
			}
		default:
			return nil, errors.New("unknown TURN/SSTP proxy option")
		}
	}

	user, pass := query.Get("username"), query.Get("password")
	if user != "" || pass != "" {
		if u.User != nil || user == "" || pass == "" {
			return nil, errors.New("TURN credentials must be a complete pair and specified once")
		}
		u.User = url.UserPassword(user, pass)
	}
	query.Del("username")
	query.Del("password")
	u.RawQuery, u.ForceQuery = query.Encode(), false
	u.Host = net.JoinHostPort(strings.ToLower(u.Hostname()), strconv.Itoa(n))
	u.Path, u.RawPath = "", ""
	return u, nil
}

// Validate credentials after the edit form has restored any masked password.
func validateBridgeCredentials(u *url.URL) error {
	if bridgePort(u.Scheme) == "" || (u.Scheme != "sstp" && u.User == nil) {
		return nil
	}
	if u.User != nil {
		password, _ := u.User.Password()
		if u.User.Username() != "" && password != "" {
			return nil
		}
	}
	return errors.New("TURN/SSTP authentication requires both username and password")
}

func bridgeURIEntry(line int, raw string) (SubEntry, bool) {
	u, err := splitBridgeURL(raw)
	if err != nil {
		return SubEntry{Line: line, Reason: err.Error()}, true
	}
	if u == nil {
		return SubEntry{}, false
	}
	e := SubEntry{Line: line, Kind: u.Scheme, Name: u.Fragment}
	u.Fragment, u.RawFragment = "", ""
	e.URL = u.String()
	return e, true
}

func hasTURNURILine(text string) bool {
	for raw := range strings.SplitSeq(text, "\n") {
		if u, _ := splitBridgeURL(raw); u != nil && (u.Scheme == "turn" || u.Scheme == "turns") && u.Hostname() != "" {
			return true
		}
	}
	return false
}

func bridgeConfigFromURL(u *url.URL) bridgeConfig {
	port, _ := strconv.Atoi(u.Port())
	q := u.Query()
	mtu, _ := strconv.Atoi(q.Get("mtu"))
	cfg := bridgeConfig{
		Scheme: u.Scheme, Server: u.Hostname(), Port: port, ServerName: q.Get("sni"),
		CAFile: q.Get("ca"), Insecure: q.Get("insecure") == "true", Realm: q.Get("realm"), MTU: mtu,
	}
	if u.User != nil {
		cfg.Username = u.User.Username()
		cfg.Password, _ = u.User.Password()
	}
	return cfg
}

func sameBridgeCredentialScope(old, next *url.URL) bool {
	if old.Scheme != next.Scheme || old.Host != next.Host || old.User.Username() != next.User.Username() {
		return false
	}
	before, after := old.Query(), next.Query()
	for _, key := range []string{"sni", "realm", "insecure", "ca"} {
		if before.Get(key) != after.Get(key) {
			return false
		}
	}
	return true
}

func bridgeClashEntry(entry SubEntry, fields map[string]string) SubEntry {
	scheme := entry.Kind
	host := strings.TrimSpace(fields["server"])
	if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		host = host[1 : len(host)-1]
	}
	if host == "" {
		entry.Reason = "缺少 server 字段"
		return entry
	}
	if tls, present := fields["tls"]; present {
		enabled, err := strconv.ParseBool(tls)
		if err != nil || (!enabled && scheme != "turn") {
			entry.Reason = "TLS setting conflicts with the TURN/SSTP protocol"
			return entry
		}
		if enabled && scheme == "turn" {
			scheme = "turns"
		}
	}
	port := strings.TrimSpace(fields["port"])
	if port == "" {
		port = bridgePort(scheme)
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 {
		entry.Reason = "proxy port must be 1-65535"
		return entry
	}
	u := &url.URL{Scheme: scheme, Host: net.JoinHostPort(host, strconv.Itoa(n))}
	if fields["username"] != "" || fields["password"] != "" {
		u.User = url.UserPassword(fields["username"], fields["password"])
	}
	q, err := bridgeClashOptions(fields)
	if err != nil {
		entry.Reason = err.Error()
		return entry
	}
	u.RawQuery = q.Encode()
	u, err = parseURL(u.String())
	if err == nil {
		err = validateBridgeCredentials(u)
	}
	if err != nil {
		entry.Reason = err.Error()
		return entry
	}
	entry.URL, entry.Kind = u.String(), u.Scheme
	return entry
}

func bridgeClashOptions(fields map[string]string) (url.Values, error) {
	query := url.Values{}
	for key, value := range fields {
		switch key {
		case "type", "name", "server", "port", "username", "password", "tls":
			continue
		case "servername":
			key = "sni"
		case "skip-cert-verify":
			key = "insecure"
		case "udp":
			if enabled, err := strconv.ParseBool(value); err != nil || enabled {
				return nil, errors.New("TURN/SSTP proxy requires TCP")
			}
			continue
		case "sni", "transport", "realm", "mtu", "ca", "insecure":
		default:
			return nil, errors.New("unsupported TURN/SSTP subscription option")
		}
		if key == "insecure" {
			insecure, err := strconv.ParseBool(value)
			if err != nil {
				return nil, errors.New("insecure must be true or false")
			}
			value = strconv.FormatBool(insecure)
		}
		query.Add(key, value)
	}
	return query, nil
}
