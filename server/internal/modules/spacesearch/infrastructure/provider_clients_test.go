package infrastructure

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	app "github.com/yyhuni/lunafox/server/internal/modules/spacesearch/application"
)

func TestHunterQueryAndMapping(t *testing.T) {
	var calls atomic.Int32
	query := `domain="example.com" && port="8443"`
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		q := r.URL.Query()
		if r.URL.Path != "/openApi/search" || q.Get("api-key") != "key+/=" || q.Get("search") != base64.URLEncoding.EncodeToString([]byte(query)) || q.Get("page") != "2" || q.Get("page_size") != "20" || q.Get("is_web") != "3" {
			t.Error("Hunter request did not preserve native parameters")
		}
		fmt.Fprint(w, `{"code":200,"data":{"total":21,"arr":[{"ip":"192.0.2.5","port":"8443","domain":"api.example.com","url":"https://api.example.com:8443/Case%2FPath?a=1","protocol":"https","base_protocol":"tcp","web_title":"Fixture title","country":"中国","province":"上海","city":"上海","component":[{"name":"nginx","version":"1.2"}]},{"ip":"2001:db8::5","port":53,"protocol":"dns","base_protocol":"udp"}]}}`)
	}))
	defer server.Close()
	result, err := NewHunterClient(server.URL, server.Client()).Search(context.Background(), app.Credentials{APIKey: "key+/="}, app.SearchInput{Query: query, Page: 2, PageSize: 20})
	if err != nil || result.Total != 21 || len(result.Results) != 2 {
		t.Fatalf("Hunter result: %+v %v", result, err)
	}
	web := app.NormalizeRecord(result.Results[0])
	udp := app.NormalizeRecord(result.Results[1])
	if !web.Importable || web.URL != "https://api.example.com:8443/Case%2FPath?a=1" || web.Target != "example.com" || web.Server != "nginx 1.2" || !udp.Importable || udp.BaseProtocol != "udp" || udp.URL != "" {
		t.Fatalf("Hunter mapping: %+v %+v", web, udp)
	}
	if calls.Load() != 1 {
		t.Fatal("Search retried unexpectedly")
	}
}

func TestShodanQueryAndMapping(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if q.Get("key") != "fixture" || q.Get("query") != "hostname:example.com port:8443" || q.Get("page") != "101" || q.Get("minify") != "true" || q.Has("size") {
			t.Error("Shodan native query/pagination changed")
		}
		fmt.Fprint(w, `{"total":10001,"matches":[{"ip_str":"192.0.2.6","port":8443,"transport":"tcp","domains":["example.com"],"hostnames":["ptr.example.com"],"ssl":{"versions":["TLSv1.3"]},"http":{"host":"api.example.com:8443","title":"Fixture TLS","server":"nginx"},"_shodan":{"module":"auto"},"location":{"country_code":"CN","country_name":"China","region_code":"31","city":"Shanghai"}},{"ip_str":"2001:db8::6","port":53,"transport":"udp","product":"DNS fixture","_shodan":{"module":"dns-udp"}}]}`)
	}))
	defer server.Close()
	result, err := NewShodanClient(server.URL, server.Client()).Search(context.Background(), app.Credentials{APIKey: "fixture"}, app.SearchInput{Query: "hostname:example.com port:8443", Page: 101, PageSize: 100})
	if err != nil || result.Total != 10001 || len(result.Results) != 2 {
		t.Fatalf("Shodan result: %+v %v", result, err)
	}
	web := app.NormalizeRecord(result.Results[0])
	udp := app.NormalizeRecord(result.Results[1])
	if !web.Importable || web.URL != "https://api.example.com:8443" || web.Target != "example.com" || web.Title != "Fixture TLS" || !udp.Importable || udp.Protocol != "dns" || udp.BaseProtocol != "udp" || udp.URL != "" {
		t.Fatalf("Shodan mapping: %+v %+v", web, udp)
	}
}

func TestSearchProvidersRejectFailuresWithoutRetryOrCredentialLeaks(t *testing.T) {
	secret := "secret+/=fixture"
	for _, fixture := range []struct {
		name   string
		status int
		body   string
		hunter bool
	}{
		{"hunter-quota", 200, `{"code":402,"message":"quota ` + secret + ` ` + url.QueryEscape(secret) + `"}`, true},
		{"hunter-malformed", 200, `{"data":{"total":0}}`, true},
		{"hunter-no-data", 200, `{"code":200}`, true},
		{"shodan-unauthorized", 401, `{"error":"invalid key ` + secret + `"}`, false},
		{"shodan-quota", 403, `{"error":"insufficient credits"}`, false},
		{"shodan-rate-limit", 429, `{"error":"rate limit"}`, false},
		{"shodan-malformed", 200, `{"total":4}`, false},
		{"shodan-html", 502, `<html>` + secret + `</html>`, false},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			var calls atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				w.WriteHeader(fixture.status)
				fmt.Fprint(w, fixture.body)
			}))
			defer server.Close()
			var client app.Provider = NewShodanClient(server.URL, server.Client())
			if fixture.hunter {
				client = NewHunterClient(server.URL, server.Client())
			}
			_, err := client.Search(context.Background(), app.Credentials{APIKey: secret}, app.SearchInput{Query: "fixture", Page: 1, PageSize: 100})
			if !errors.Is(err, app.ErrProvider) || strings.Contains(err.Error(), secret) || strings.Contains(err.Error(), url.QueryEscape(secret)) {
				t.Fatalf("unsafe or missing provider failure: %v", err)
			}
			if calls.Load() != 1 {
				t.Fatal("Provider failure was retried")
			}
		})
	}
}

func TestSearchProvidersDoNotFollowCredentialRedirects(t *testing.T) {
	var forwarded atomic.Int32
	destination := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { forwarded.Add(1) }))
	defer destination.Close()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, destination.URL+"?"+r.URL.RawQuery, http.StatusFound)
	}))
	defer server.Close()
	for _, client := range []app.Provider{NewHunterClient(server.URL, server.Client()), NewShodanClient(server.URL, server.Client())} {
		if _, err := client.Search(context.Background(), app.Credentials{APIKey: "fixture"}, app.SearchInput{Query: "fixture", Page: 1, PageSize: 100}); !errors.Is(err, app.ErrProvider) {
			t.Fatal("redirect accepted", err)
		}
	}
	if forwarded.Load() != 0 {
		t.Fatal("API credentials followed redirect")
	}
}

func TestProviderAccountChecks(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api-info":
			fmt.Fprint(w, `{"plan":"fixture","query_credits":0}`)
		case "/openApi/search":
			if r.URL.Query().Get("page_size") != "10" {
				t.Error("Hunter account check changed its small page size")
			}
			fmt.Fprint(w, `{"code":200,"data":{"total":0,"arr":[]}}`)
		default:
			t.Error("Unexpected credential check endpoint")
		}
	}))
	defer server.Close()
	for _, client := range []app.Provider{NewHunterClient(server.URL, server.Client()), NewShodanClient(server.URL, server.Client())} {
		if err := client.Test(context.Background(), app.Credentials{APIKey: "fixture"}); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if _, err := client.Search(ctx, app.Credentials{APIKey: "fixture"}, app.SearchInput{Query: "fixture", Page: 1, PageSize: 100}); !errors.Is(err, context.Canceled) {
			t.Fatal("cancelled request ignored", err)
		}
	}
}
