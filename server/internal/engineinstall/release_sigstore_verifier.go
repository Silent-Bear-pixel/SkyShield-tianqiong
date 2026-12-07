package engineinstall

import (
	"context"
	"fmt"
	"strings"

	"github.com/yyhuni/lunafox/contracts/ociartifact"
)

// NewReleaseSignatureVerifier keeps upstream and SkyShield release identities
// separate. A SkyShield signature cannot authorize an upstream repository or
// vice versa, including when signature material is fetched through a mirror.
func NewReleaseSignatureVerifier() DigestReferenceSignatureVerifier {
	return &releaseSignatureVerifier{
		upstream:  NewLazyProductionSigstoreKeylessVerifier(SigstoreKeylessPolicy{Repository: "yyhuni/lunafox", Workflow: ".github/workflows/public-validate.yml", RefPattern: "refs/heads/main"}),
		skyshield: NewLazyProductionSigstoreKeylessVerifier(SigstoreKeylessPolicy{Repository: "Vme18000yuan/SkyShield", Workflow: ".github/workflows/sign-release.yml", RefPattern: "refs/heads/main"}),
	}
}

type releaseSignatureVerifier struct {
	upstream  DigestReferenceSignatureVerifier
	skyshield DigestReferenceSignatureVerifier
}

func (v *releaseSignatureVerifier) selectVerifier(identity ociartifact.DigestReference) DigestReferenceSignatureVerifier {
	if identity.Registry == "docker.io" && strings.HasPrefix(identity.Repository, "solder110/skyshield-engine-") {
		return v.skyshield
	}
	return v.upstream
}

func (v *releaseSignatureVerifier) VerifyReference(ctx context.Context, identity ociartifact.DigestReference) error {
	return v.selectVerifier(identity).VerifyReference(ctx, identity)
}

func (v *releaseSignatureVerifier) VerifyReferenceWithTransport(ctx context.Context, identity, transport ociartifact.DigestReference) error {
	if identity.Repository != transport.Repository || identity.Digest != transport.Digest {
		return fmt.Errorf("signature transport must preserve repository and digest")
	}
	verifier, ok := v.selectVerifier(identity).(DigestReferenceSignatureTransportVerifier)
	if !ok {
		return fmt.Errorf("release signature verifier does not support transport")
	}
	return verifier.VerifyReferenceWithTransport(ctx, identity, transport)
}
