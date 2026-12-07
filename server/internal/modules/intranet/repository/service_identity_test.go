package repository

import "testing"

func TestServiceIdentityCorrectsMySQLDenialWithoutPortAssumptions(t *testing.T) {
	denial := "Host 'fixture-client' is not allowed to connect to this MySQL server"
	for _, prefix := range []string{"", "H j "} {
		name, version, _ := serviceIdentity(map[string]any{"service": "http", "version": "incorrect-http-version", "product": "Open Lighting Architecture daemon", "banner": prefix + denial})
		if name != "mysql" || version != "" {
			t.Fatalf("MySQL error was misclassified: %s %s", name, version)
		}
	}
	for _, banner := range []string{
		"HTTP/1.1 403 Forbidden\r\n\r\n" + denial,
		"HTTP/1.1 200 OK\r\n\r\nmysql_native_password",
		"<html>" + denial + "</html>",
	} {
		name, version, _ := serviceIdentity(map[string]any{"service": "http", "version": "1.1", "banner": banner})
		if name != "http" || version != "1.1" {
			t.Fatal("HTTP page content changed its protocol classification")
		}
	}
	_, version, _ := serviceIdentity(map[string]any{"service": "http", "product": "nginx"})
	if version != "" {
		t.Fatal("product name presented as a version")
	}
}
