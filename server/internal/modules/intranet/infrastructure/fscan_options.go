package infrastructure

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	app "github.com/yyhuni/lunafox/server/internal/modules/intranet/application"
)

func scanOptions(scan app.Scan) (app.ScanOptions, error) {
	var options app.ScanOptions
	if len(scan.Options) > 0 {
		if e := json.Unmarshal(scan.Options, &options); e != nil {
			return options, e
		}
	}
	return app.NormalizeScanOptions(scan.Mode, options)
}

func fscanArguments(scan app.Scan, targetFile, output, portFile string) ([]string, error) {
	o, e := scanOptions(scan)
	if e != nil {
		return nil, e
	}
	modules := []string{"netbios"}
	if scan.Mode == "assessment" {
		modules = []string{"netbios", "smb", "redis", "mongodb", "memcached"}
		if o.BruteForce {
			modules = slices.Clone(app.AssessmentServices)
		}
		if len(o.Services) > 0 {
			modules = slices.Clone(o.Services)
		}
		if o.RedisExploit != nil && !slices.Contains(modules, "redis") {
			modules = append(modules, "redis")
		}
		if o.WebPOC {
			modules = append(modules, "webtitle")
			if o.POCFilter != "" {
				modules = append(modules, "webpoc")
			}
		}
	} else if scan.Mode != "discovery" {
		return nil, app.ErrInvalid
	}
	args := []string{"-hf", targetFile, "-pf", portFile, "-m", strings.Join(modules, ","), "-np", "-ntp", "-nsp", "-max-redirect", "0", "-t", "32", "-mt", "4", "-num", "4", "-time", "3", "-gt", "1700", "-o", output, "-f", "json", "-silent", "-nocolor", "-nopg"}
	if !o.BruteForce {
		args = append(args, "-nobr")
	}
	if !o.WebPOC {
		args = append(args, "-nopoc")
	}
	if o.POCFilter != "" {
		args = append(args, "-full", "-pocname", o.POCFilter)
	}
	if o.RedisExploit == nil {
		args = append(args, "-noredis")
	} else {
		args = append(args, "-rwp", o.RedisExploit.WritePath, "-rwc", o.RedisExploit.WriteContent)
	}
	return args, nil
}

func validatePOCFilter(filter string, names []string) error {
	for _, keyword := range strings.Split(filter, ",") {
		found := false
		for _, name := range names {
			found = found || strings.Contains(strings.ToLower(name), strings.ToLower(keyword))
		}
		if !found {
			return fmt.Errorf("%w：没有匹配 %q 的内置 Web PoC，请通过 network_pocs 查询名称", app.ErrInvalid, keyword)
		}
	}
	return nil
}
