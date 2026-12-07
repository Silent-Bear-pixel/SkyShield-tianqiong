package core

import (
	"bytes"
	"strings"

	"github.com/shadow1ng/fscan/core/portfinger"
)

// Identify a framed MySQL greeting or connection error before broad text
// fingerprints see its binary length/error bytes. No port-number assumption.
func (i *Info) skyshieldIdentifyMySQL(response []byte) bool {
	if len(response) < 5 || response[3] > 1 {
		return false
	}
	length := int(response[0]) | int(response[1])<<8 | int(response[2])<<16
	if length < 3 || length > len(response)-4 {
		return false
	}
	payload := response[4 : 4+length]
	version, source := "", ""
	switch payload[0] {
	case 0xff:
		code := int(payload[1]) | int(payload[2])<<8
		if code < 1000 || code > 4999 || len(payload) < 4 {
			return false
		}
		if payload[3] == '#' {
			if len(payload) < 10 {
				return false
			}
			for _, c := range payload[4:9] {
				if !(c >= '0' && c <= '9' || c >= 'A' && c <= 'Z') {
					return false
				}
			}
		}
		source = "mysql_error_packet"
	case 10:
		end := bytes.IndexByte(payload[1:], 0) + 1
		if end <= 1 || end > 128 || payload[1] < '0' || payload[1] > '9' || !bytes.Contains(payload[1:end], []byte(".")) {
			return false
		}
		// Version terminator + connection ID + salt + filler + capabilities.
		if len(payload) < end+16 || payload[end+13] != 0 {
			return false
		}
		version, source = string(payload[1:end]), "mysql_handshake"
	default:
		return false
	}
	product := "MySQL"
	if strings.Contains(strings.ToLower(version), "mariadb") {
		product = "MariaDB"
	}
	extras := map[string]string{"vendor_product": product, "detected_by": source}
	if version != "" {
		extras["version"] = version
	}
	i.Result.Service.Name = "mysql"
	i.Result.Service.Extras = extras
	i.Result.Extras = extras
	i.Result.Banner = portfinger.TrimBanner(string(response))
	i.Found = true
	return true
}
