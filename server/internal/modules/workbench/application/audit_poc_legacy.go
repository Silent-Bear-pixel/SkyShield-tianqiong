package application

import (
	"fmt"
	"net/url"
	"strings"

	"mvdan.cc/sh/v3/expand"
	"mvdan.cc/sh/v3/syntax"
)

// Compatibility is read-only: translate literal curl arguments in old reports,
// never execute a command, expand an environment variable or read a local file.
// Unsupported options fail explicitly instead of inventing a different request.
func legacyCurlPoC(value string) (string, error) {
	value = strings.TrimSpace(strings.ReplaceAll(value, "\r\n", "\n"))
	blocks := pocFence.FindAllStringSubmatchIndex(value, -1)
	commands := []string{value}
	var notes []string
	tail, last := "", 0
	if len(blocks) > 0 {
		commands = nil
		for _, block := range blocks {
			commands = append(commands, strings.TrimSpace(value[block[6]:block[7]]))
			notes = append(notes, strings.ReplaceAll(value[last:block[0]], "curl 命令", "HTTP 原始请求"))
			last = block[1]
		}
		tail = value[last:]
	}
	var requests []string
	for index, command := range commands {
		if len(notes) > 0 {
			if shellPoCLine.MatchString(notes[index]) {
				return "", fmt.Errorf("commands outside the request block are unsupported")
			}
			requests = append(requests, notes[index])
		}
		file, err := syntax.NewParser().Parse(strings.NewReader(command), "historical-poc")
		if err != nil || len(file.Stmts) == 0 || len(file.Stmts) > 20 {
			return "", fmt.Errorf("unsupported command syntax")
		}
		for _, stmt := range file.Stmts {
			call, ok := stmt.Cmd.(*syntax.CallExpr)
			if !ok || len(call.Assigns) > 0 || len(stmt.Redirs) > 0 || stmt.Background || stmt.Coprocess || stmt.Negated {
				return "", fmt.Errorf("only literal curl requests can be converted")
			}
			var args []string
			for _, word := range call.Args {
				if !literalPoCWord(word.Parts) {
					return "", fmt.Errorf("shell expansion is not supported")
				}
				arg, err := expand.Literal(&expand.Config{Env: expand.ListEnviron()}, word)
				if err != nil {
					return "", err
				}
				args = append(args, arg)
			}
			if len(args) < 2 || args[0] != "curl" {
				return "", fmt.Errorf("not a curl request")
			}
			raw, err := literalCurlRequest(args[1:])
			if err != nil {
				return "", err
			}
			requests = append(requests, raw)
		}
	}
	if shellPoCLine.MatchString(tail) {
		return "", fmt.Errorf("commands outside the request block are unsupported")
	}
	return strings.Join(requests, "\n\n") + tail, nil
}

func literalPoCWord(parts []syntax.WordPart) bool {
	for _, part := range parts {
		switch p := part.(type) {
		case *syntax.Lit:
		case *syntax.SglQuoted:
			if p.Dollar { // ANSI-C strings are not needed for HTTP report compatibility.
				return false
			}
		case *syntax.DblQuoted:
			if p.Dollar || !literalPoCWord(p.Parts) {
				return false
			}
		default:
			return false
		}
	}
	return true
}

func literalCurlRequest(args []string) (string, error) {
	method, target := "", ""
	get := false
	var headers, data []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		option, inline, hasInline := arg, "", false
		if strings.HasPrefix(arg, "--") {
			option, inline, hasInline = strings.Cut(arg, "=")
		} else if len(arg) > 2 && (strings.HasPrefix(arg, "-X") || strings.HasPrefix(arg, "-H") || strings.HasPrefix(arg, "-d") || strings.HasPrefix(arg, "-b")) {
			option, inline, hasInline = arg[:2], arg[2:], true
		}
		value := func() (string, error) {
			if hasInline {
				return inline, nil
			}
			i++
			if i >= len(args) {
				return "", fmt.Errorf("missing curl option value")
			}
			return args[i], nil
		}
		switch option {
		case "-X", "--request", "-H", "--header", "-b", "--cookie", "--url", "-d", "--data", "--data-raw", "--data-binary", "--data-urlencode":
			v, err := value()
			if err != nil {
				return "", err
			}
			switch option {
			case "-X", "--request":
				method = v
			case "-H", "--header":
				if strings.HasPrefix(v, "@") || strings.ContainsAny(v, "\r\n") {
					return "", fmt.Errorf("header files or control characters are not supported")
				}
				headers = append(headers, v)
			case "-b", "--cookie":
				if !strings.Contains(v, "=") || strings.ContainsAny(v, "\r\n") {
					return "", fmt.Errorf("cookie files are not supported")
				}
				headers = append(headers, "Cookie: "+v)
			case "--url":
				if target != "" {
					return "", fmt.Errorf("multiple curl URLs are not supported")
				}
				target = v
			default:
				if option != "--data-raw" && strings.HasPrefix(v, "@") {
					return "", fmt.Errorf("request body files are not supported")
				}
				if option == "--data-urlencode" {
					name, content, named := strings.Cut(v, "=")
					if named {
						v = name + "=" + url.QueryEscape(content)
					} else {
						if strings.Contains(v, "@") {
							return "", fmt.Errorf("request body files are not supported")
						}
						v = url.QueryEscape(v)
					}
				}
				data = append(data, v)
			}
		case "-G", "--get":
			get = true
		case "-I", "--head":
			method = "HEAD"
		case "-i", "--include", "-s", "--silent", "-S", "--show-error", "-k", "--insecure", "-L", "--location", "--globoff":
		default:
			if strings.HasPrefix(arg, "-") {
				// Common display/TLS flags are often combined as -sSik.
				if strings.HasPrefix(arg, "--") || strings.Trim(arg[1:], "sSikL") != "" {
					return "", fmt.Errorf("unsupported curl option")
				}
			} else if target == "" {
				target = arg
			} else {
				return "", fmt.Errorf("multiple curl URLs are not supported")
			}
		}
	}
	u, err := url.Parse(target)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil || strings.ContainsAny(u.Host, "\r\n") {
		return "", fmt.Errorf("literal HTTP URL required")
	}
	body := strings.Join(data, "&")
	if get && len(data) > 0 {
		if u.RawQuery != "" {
			u.RawQuery += "&"
		}
		u.RawQuery += body
		body = ""
	}
	if method == "" {
		method = "GET"
		if len(data) > 0 && !get {
			method = "POST"
		}
	}
	host, contentType := false, false
	for _, header := range headers {
		name, _, _ := strings.Cut(header, ":")
		host = host || strings.EqualFold(name, "Host")
		contentType = contentType || strings.EqualFold(name, "Content-Type")
	}
	if !host {
		headers = append([]string{"Host: " + u.Host}, headers...)
	}
	if len(data) > 0 && !get && !contentType {
		headers = append(headers, "Content-Type: application/x-www-form-urlencoded")
	}
	raw := method + " " + u.RequestURI() + " HTTP/1.1\n" + strings.Join(headers, "\n") + "\n\n" + body
	if err := validateRawRequest(raw); err != nil {
		return "", err
	}
	return "传输协议：" + strings.ToUpper(u.Scheme) + "\n\n```http\n" + raw + "\n```", nil
}
