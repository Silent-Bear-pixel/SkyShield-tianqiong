#!/usr/bin/env python3
"""Deterministic adapter fixes for the pinned fscan source; no network execution."""
from pathlib import Path
import shutil
import subprocess
import sys


def apply(source: Path, commit: str):
    root = Path(__file__).resolve().parent

    def patch(relative, edits):
        text = subprocess.check_output(["git", "-C", str(source), "show", f"{commit}:{relative}"], text=True)
        for old, new in edits:
            if text.count(old) != 1:
                raise RuntimeError(f"Pinned fscan source changed: {relative}: {old[:80]}")
            text = text.replace(old, new, 1)
        (source / relative).write_text(text)

    patch("core/network_profiler.go", [("if len(hosts) == 0 {", "if session.Config.DisableTcpProbe || len(hosts) == 0 {")])
    patch("core/service_probe.go", [
        ("\tresult := &i.Result\n\tvar (", "\tif i.skyshieldIdentifyMySQL(response) {\n\t\treturn\n\t}\n\n\tresult := &i.Result\n\tvar ("),
    ])
    patch("core/port_scan.go", [
        ("\tbanner := strings.ToLower(info.Banner)\n", "\tbanner := strings.ToLower(info.Banner)\n\tif strings.HasPrefix(strings.TrimSpace(banner), \"http/\") {\n\t\treturn\n\t}\n"),
        ('"info":           "info",', '"info":           "info",\n\t\t"detected_by":    "detected_by",'),
    ])
    patch("plugins/services/redis.go", [
        ("testConfig.Concurrency = 20 // Redis 默认并发度更高", "// Honor the explicitly configured module concurrency."),
        ("func (p *RedisPlugin) exploit(ctx context.Context, info *common.HostInfo, conn net.Conn, password string, config *common.Config, session *common.ScanSession) {", "func (p *RedisPlugin) exploit(ctx context.Context, info *common.HostInfo, conn net.Conn, password string, config *common.Config, session *common.ScanSession) {\n\tif !config.Redis.Disabled && config.Redis.WritePath != \"\" && config.Redis.WriteContent != \"\" {\n\t\tp.skyshieldWriteFile(ctx, info, conn, config, session)\n\t\treturn\n\t}"),
    ])
    patch("plugins/web/webtitle.go", [("if statusCode >= 300 && statusCode < 400 {", "if config.Network.MaxRedirects > 0 && statusCode >= 300 && statusCode < 400 {")])
    patch("webscan/lib/Client.go", [("\treturn nil\n}\n\n// configureHTTPProxy", "\treturn skyshieldScopeHTTP()\n}\n\n// configureHTTPProxy")])
    patch("webscan/web_scan.go", [
        ("if cfg.POC.PocName == \"\" && len(info.Info) == 0 {", "if cfg.POC.PocName != \"\" {\n\t\texecutePOCs(ctx, config.PocInfo{Target: target, PocName: cfg.POC.PocName}, cfg, session, pocs)\n\t} else if len(info.Info) == 0 {"),
        ("strings.Contains(strings.ToLower(poc.Name), searchName)", "skyshieldMatchPOC(poc.Name, searchName)"),
    ])
    for local, target in {
        "redis_file_write.go": "plugins/services/skyshield_redis_file_write.go",
        "web_scope.go": "webscan/lib/skyshield_scope.go",
        "poc_filter.go": "webscan/skyshield_poc_filter.go",
        "mysql_fingerprint.go": "core/skyshield_mysql_fingerprint.go",
        "mysql_fingerprint_test.go": "core/skyshield_mysql_fingerprint_test.go",
    }.items():
        shutil.copyfile(root / local, source / target)
    subprocess.run(["gofmt", "-w", "plugins/services/skyshield_redis_file_write.go", "webscan/lib/skyshield_scope.go", "webscan/skyshield_poc_filter.go", "core/skyshield_mysql_fingerprint.go", "core/service_probe.go", "core/port_scan.go", "plugins/services/redis.go", "webscan/web_scan.go", "plugins/web/webtitle.go", "webscan/lib/Client.go"], cwd=source, check=True)


if __name__ == "__main__":
    apply(Path(sys.argv[1]), sys.argv[2])
