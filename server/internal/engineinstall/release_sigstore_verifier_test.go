package engineinstall

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/yyhuni/lunafox/contracts/ociartifact"
)

type releaseSignatureProbe struct {
	calls               int
	identity, transport ociartifact.DigestReference
}

func (p *releaseSignatureProbe) VerifyReference(_ context.Context, ref ociartifact.DigestReference) error {
	p.calls++
	p.identity = ref
	return errors.New("signature rejected")
}
func (p *releaseSignatureProbe) VerifyReferenceWithTransport(_ context.Context, ref, transport ociartifact.DigestReference) error {
	p.calls++
	p.identity = ref
	p.transport = transport
	return errors.New("signature rejected")
}

func TestReleaseSignatureIdentityCannotCrossRepositories(t *testing.T) {
	for _, test := range []struct {
		registry, repository string
		own                  bool
	}{
		{"docker.io", "solder110/skyshield-engine-directory-scan", true},
		{"docker.io", "yyhuni/lunafox-engine-runtime-directory-scan", false},
		{"docker.io", "solder110-other/skyshield-engine-directory-scan", false},
		{"untrusted.example", "solder110/skyshield-engine-directory-scan", false},
	} {
		upstream, own := &releaseSignatureProbe{}, &releaseSignatureProbe{}
		v := &releaseSignatureVerifier{upstream: upstream, skyshield: own}
		ref := ociartifact.DigestReference{Registry: test.registry, Repository: test.repository, Digest: "sha256:" + strings.Repeat("a", 64)}
		if err := v.VerifyReference(context.Background(), ref); err == nil {
			t.Fatal("signature error was suppressed")
		}
		if (own.calls == 1) != test.own || own.calls+upstream.calls != 1 {
			t.Fatalf("incorrect policy for %+v", test)
		}
		transport := ref
		transport.Registry = "mirror.example"
		if err := v.VerifyReferenceWithTransport(context.Background(), ref, transport); err == nil {
			t.Fatal("mirror signature error was suppressed")
		}
		selected := upstream
		if test.own {
			selected = own
		}
		if selected.identity != ref || selected.transport != transport {
			t.Fatal("mirror changed signed identity")
		}
		transport.Repository = "other/repository"
		if err := v.VerifyReferenceWithTransport(context.Background(), ref, transport); err == nil {
			t.Fatal("accepted changed repository")
		}
		if own.calls+upstream.calls != 2 {
			t.Fatal("invalid mirror reached verifier")
		}
	}
}
