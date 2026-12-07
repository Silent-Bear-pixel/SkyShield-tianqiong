package repository

import (
	"regexp"
	"strings"
)

// fscan replaces non-printable packet headers with spaces in stored banners.
// Its older generic HTTP rule matched a MySQL ERR 1130 packet. The full denial
// message is specific evidence even after that lossy banner conversion.
var mysqlDeniedHostBanner = regexp.MustCompile(`(?i)^[^\r\n<>]{0,12}host '[^'\r\n]+' is not allowed to connect to this mysql server\.?$`)

func serviceIdentity(details map[string]any) (name, version, banner string) {
	name = detailString(details, "service", "service_name", "protocol")
	version = detailString(details, "version")
	banner = detailString(details, "banner", "title")
	if mysqlDeniedHostBanner.MatchString(strings.TrimSpace(banner)) {
		name = "mysql"
		// The denied greeting does not identify a server version. In the old
		// output, product/version metadata belonged to the false HTTP match.
		version = ""
	}
	return name, version, banner
}
