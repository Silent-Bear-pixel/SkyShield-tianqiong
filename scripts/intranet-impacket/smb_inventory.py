#!/usr/bin/env python3
"""Read-only SMB negotiation using the installed, unmodified Impacket library."""
import argparse
import importlib.metadata
import ipaddress
import json
import sys

from impacket import smb, smb3structs
from impacket.smbconnection import SMBConnection


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--host")
    parser.add_argument("--port", type=int)
    args = parser.parse_args()
    version = importlib.metadata.version("impacket")
    if args.check:
        print(json.dumps({"version": version}))
        return
    host = str(ipaddress.ip_address(args.host))
    if not args.port or not 1 <= args.port <= 65535 or args.port == 139:
        raise ValueError("invalid SMB port")
    client = SMBConnection(host, host, sess_port=args.port, timeout=5)
    try:
        dialect = client.getDialect()
        connection = client.getSMBServer()
        if dialect == smb.SMB_DIALECT:
            signing = bool(client.isSigningRequired())
        elif dialect >= smb3structs.SMB2_DIALECT_30:
            signing = bool(connection._Connection["ServerSecurityMode"] & smb3structs.SMB2_NEGOTIATE_SIGNING_REQUIRED)
        else:
            signing = bool(client.isSigningRequired())
        print(json.dumps({"ip": host, "port": args.port, "dialect": str(dialect), "signing_required": signing, "version": version}))
    finally:
        client.close()


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print(str(exc)[:512], file=sys.stderr)
        sys.exit(1)
