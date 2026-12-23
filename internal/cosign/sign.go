package cosign

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	fulciocli "github.com/sigstore/cosign/v3/cmd/cosign/cli/fulcio"
	cosignopts "github.com/sigstore/cosign/v3/cmd/cosign/cli/options"
	pkgcosign "github.com/sigstore/cosign/v3/pkg/cosign"
	cbundle "github.com/sigstore/cosign/v3/pkg/cosign/bundle"
	cosignenv "github.com/sigstore/cosign/v3/pkg/cosign/env"
	cremote "github.com/sigstore/cosign/v3/pkg/cosign/remote"
	"github.com/sigstore/cosign/v3/pkg/oci"
	"github.com/sigstore/cosign/v3/pkg/oci/mutate"
	ociremote "github.com/sigstore/cosign/v3/pkg/oci/remote"
	"github.com/sigstore/cosign/v3/pkg/oci/static"
	"github.com/sigstore/cosign/v3/pkg/oci/walk"
	sigs "github.com/sigstore/cosign/v3/pkg/signature"

	// Registers the ambient OIDC providers (SIGSTORE_ID_TOKEN, GitHub
	// Actions, SPIFFE, ...) consulted for keyless signing.
	_ "github.com/sigstore/cosign/v3/pkg/providers/all"

	sdkplugin "github.com/oakwood-commons/scafctl-plugin-sdk/plugin"
	sdkprovider "github.com/oakwood-commons/scafctl-plugin-sdk/provider"
	"github.com/sigstore/cosign/v3/pkg/providers"
	protobundle "github.com/sigstore/protobuf-specs/gen/pb-go/bundle/v1"
	protocommon "github.com/sigstore/protobuf-specs/gen/pb-go/common/v1"
	protorekor "github.com/sigstore/protobuf-specs/gen/pb-go/rekor/v1"
	rekorclient "github.com/sigstore/rekor/pkg/client"
	"github.com/sigstore/rekor/pkg/generated/client"
	sgroot "github.com/sigstore/sigstore-go/pkg/root"
	sgsign "github.com/sigstore/sigstore-go/pkg/sign"
	"github.com/sigstore/sigstore/pkg/cryptoutils"
	"github.com/sigstore/sigstore/pkg/signature"
	signatureoptions "github.com/sigstore/sigstore/pkg/signature/options"
	sigpayload "github.com/sigstore/sigstore/pkg/signature/payload"
)

const (
	// ReferrersModeOCI11 stores signatures as OCI 1.1 referrer artifacts.
	ReferrersModeOCI11 = "oci-1-1"
	// ReferrersModeLegacy stores signatures under sha256-<digest>.sig tags.
	ReferrersModeLegacy = "legacy"

	// cosignSignatureArtifactType is the media type cosign sets on
	// manifest.config.mediaType for OCI 1.1 signature referrers (surfaced by
	// registries as the referrer descriptor's artifactType).
	cosignSignatureArtifactType = "application/vnd.dev.cosign.artifact.sig.v1+json"
)

// signIdentity holds the resolved, validated signing-identity inputs shared
// by the sign and sign-blob operations.
type signIdentity struct {
	key              string
	keyless          bool
	oidcHandler      string
	fulcioURL        string
	rekorURL         string
	tlogUpload       bool
	skipFulcioVerify bool
}

// signConfig holds the resolved, validated inputs of the sign operation.
type signConfig struct {
	signIdentity
	ref           string
	referrersMode string
	annotations   map[string]string
	recursive     bool
}

// signer carries the signing identity for one executeSign call.
// For keyless signing, cert and chain hold the Fulcio-issued certificate.
type signer struct {
	sv    signature.SignerVerifier
	cert  []byte
	chain []byte
}

// Close releases any hardware-backed key handles.
func (s *signer) Close() {
	if c, ok := s.sv.(interface{ Close() }); ok {
		c.Close()
	}
}

// signResult captures what one signature write produced.
type signResult struct {
	digest          string // digest of the signed subject
	signatureDigest string // digest of the signature artifact
	payloadDigest   string // digest of the signed payload blob
	tlogIndex       int64
	tlogSet         bool
}

// passFunc supplies the password for encrypted cosign keys from the
// COSIGN_PASSWORD environment variable. It never prompts: the plugin runs
// non-interactively, so an unset password surfaces as a key-decryption
// error rather than a hanging prompt.
func passFunc(bool) ([]byte, error) {
	return []byte(os.Getenv("COSIGN_PASSWORD")), nil
}

// executeSign signs the artifact referenced by ref and attaches the
// signature to the registry, mirroring `cosign sign` in-process.
//
// No cosign binary is invoked; everything runs through the embedded
// sigstore libraries (the AC #3 no-shell guarantee).
func (p *Plugin) executeSign(ctx context.Context, input map[string]any) (*sdkprovider.Output, error) {
	cfg, err := parseSignConfig(input)
	if err != nil {
		return nil, err
	}

	retryOpts, err := parseRetry(input)
	if err != nil {
		return nil, err
	}

	ref, err := p.parseReference(cfg.ref)
	if err != nil {
		return nil, err
	}

	opts := p.remoteOptions(ctx, retryOpts...)

	// Build the signer before touching the registry so a bad key or missing
	// identity fails fast, without network side effects first.
	sign, err := p.buildSigner(ctx, &cfg.signIdentity)
	if err != nil {
		return nil, err
	}
	defer sign.Close()

	// Resolve the subject up front: a tag ref is resolved to its digest
	// here, and the digest is what gets signed.
	desc, err := remote.Get(ref, opts...)
	if err != nil {
		return nil, mapRegistryError(fmt.Sprintf("sign: resolving %q to a digest", cfg.ref), err)
	}

	ociOpts := []ociremote.Option{ociremote.WithRemoteOptions(opts...)}
	if p.insecure {
		ociOpts = append(ociOpts, ociremote.WithNameOptions(name.Insecure))
	}

	// Fetching the real entity (not a digest-only stub) lets the dupe
	// detector see existing signatures, so re-signing with the same key
	// does not stack duplicate entries.
	se, err := ociremote.SignedEntity(ref, ociOpts...)
	if err != nil {
		return nil, mapRegistryError(fmt.Sprintf("sign: accessing %q", cfg.ref), err)
	}

	var rekorClient *client.Rekor
	if cfg.tlogUpload {
		rekorClient, err = newRekorClient(cfg.rekorURL)
		if err != nil {
			return nil, fmt.Errorf("creating Rekor client for %q: %w", cfg.rekorURL, err)
		}
	}

	var results []signResult
	// Without recursive, stop after the root entity (cosign's own behavior).
	errDone := error(nil)
	if !cfg.recursive {
		errDone = mutate.ErrSkipChildren
	}
	err = walk.SignedEntity(ctx, se, func(ctx context.Context, child oci.SignedEntity) error {
		h, derr := child.(interface{ Digest() (v1.Hash, error) }).Digest()
		if derr != nil {
			return fmt.Errorf("computing digest: %w", derr)
		}
		childDigest := ref.Context().Digest(h.String())
		res, serr := p.signOne(ctx, cfg, sign, childDigest, child, ociOpts, opts, rekorClient)
		if serr != nil {
			return serr
		}
		results = append(results, res)
		return errDone
	})
	if err != nil {
		return nil, fmt.Errorf("signing: %w", err)
	}

	root := results[0]
	digests := make([]string, 0, len(results))
	for _, r := range results {
		digests = append(digests, r.digest)
	}

	data := map[string]any{
		"success":          true,
		"ref":              cfg.ref,
		"digest":           desc.Digest.String(),
		"mediaType":        string(desc.MediaType),
		"signature_digest": root.signatureDigest,
		"signed_digests":   digests,
		"referrers_mode":   cfg.referrersMode,
	}
	if root.tlogSet {
		data["tlog_index"] = root.tlogIndex
		data["tlog_url"] = tlogEntryURL(cfg.rekorURL, root.tlogIndex)
	}
	if sign.cert != nil {
		data["certificate"] = string(sign.cert)
	}

	return &sdkprovider.Output{Data: data}, nil
}

// signOne builds the payload for one subject digest, signs it, attaches the
// signature to the entity, and writes it to the registry.
func (p *Plugin) signOne(ctx context.Context, cfg *signConfig, sign *signer, digest name.Digest, se oci.SignedEntity, ociOpts []ociremote.Option, opts []remote.Option, rekorClient *client.Rekor) (signResult, error) {
	res := signResult{digest: digest.DigestStr()}

	payload, err := (&sigpayload.Cosign{
		Image:       digest,
		Annotations: payloadAnnotations(cfg.annotations),
	}).MarshalJSON()
	if err != nil {
		return res, fmt.Errorf("building signature payload: %w", err)
	}
	payloadDigestBytes := sha256.Sum256(payload)
	res.payloadDigest = "sha256:" + hex.EncodeToString(payloadDigestBytes[:])

	sig, err := sign.sv.SignMessage(bytes.NewReader(payload), signatureoptions.WithContext(ctx))
	if err != nil {
		return res, fmt.Errorf("signing payload: %w", err)
	}

	ociSig, err := static.NewSignature(payload, base64.StdEncoding.EncodeToString(sig))
	if err != nil {
		return res, fmt.Errorf("creating signature layer: %w", err)
	}
	if sign.cert != nil {
		if ociSig, err = mutate.Signature(ociSig, mutate.WithCertChain(sign.cert, sign.chain)); err != nil {
			return res, fmt.Errorf("attaching certificate: %w", err)
		}
	}
	if rekorClient != nil {
		entry, uerr := p.uploadToRekor(ctx, sign, sig, payloadDigestBytes[:], rekorClient)
		if uerr != nil {
			return res, fmt.Errorf("uploading to transparency log: %w", uerr)
		}
		if entry != nil {
			res.tlogIndex = entry.GetLogIndex()
			res.tlogSet = true
		}
		if b := rekorBundleFromTLE(entry); b != nil {
			if ociSig, err = mutate.Signature(ociSig, mutate.WithBundle(b)); err != nil {
				return res, fmt.Errorf("attaching transparency log bundle: %w", err)
			}
		}
	}

	newSE, err := mutate.AttachSignatureToEntity(se, ociSig, mutate.WithDupeDetector(cremote.NewDupeDetector(sign.sv)))
	if err != nil {
		return res, fmt.Errorf("attaching signature to entity: %w", err)
	}

	if cfg.referrersMode == ReferrersModeLegacy {
		if err := ociremote.WriteSignatures(digest.Repository, newSE, ociOpts...); err != nil {
			return res, mapRegistryError("sign: writing signature image", err)
		}
		res.signatureDigest, err = p.lookupLegacySignatureDigest(digest, ociOpts, opts, res.payloadDigest)
		if err != nil {
			return res, err
		}
		return res, nil
	}

	if err := ociremote.WriteSignaturesExperimentalOCI(digest, newSE, ociOpts...); err != nil {
		return res, mapRegistryError("sign: writing signature referrer", err)
	}
	res.signatureDigest, err = p.lookupReferrerSignatureDigest(digest, opts, res.payloadDigest)
	if err != nil {
		return res, err
	}
	return res, nil
}

// newRekorClient constructs a Rekor v1 client configured with cosign's
// User-Agent and a single retry for transient transport errors.
func newRekorClient(rekorURL string) (*client.Rekor, error) {
	return rekorclient.GetRekorClient(
		rekorURL,
		rekorclient.WithUserAgent(cosignopts.UserAgent()),
		rekorclient.WithRetryCount(1),
	)
}

// uploadToRekor writes the signature and SHA-256 payload digest to the Rekor
// transparency log, using the signing certificate (keyless) or the public key
// (key-based) as the verification material. The caller supplies the digest of
// the signed bytes so large blobs never need to be held in memory twice.
func (p *Plugin) uploadToRekor(ctx context.Context, sign *signer, sig, digest []byte, rc *client.Rekor) (*protorekor.TransparencyLogEntry, error) {
	var verifierPEM []byte
	var err error
	if sign.cert != nil {
		verifierPEM = sign.cert
	} else {
		pub, perr := sign.sv.PublicKey()
		if perr != nil {
			return nil, fmt.Errorf("getting public key: %w", perr)
		}
		verifierPEM, err = cryptoutils.MarshalPublicKeyToPEM(pub)
		if err != nil {
			return nil, fmt.Errorf("marshaling public key: %w", err)
		}
	}

	pb, err := newProtobufBundle(sign, sig, digest, nil)
	if err != nil {
		return nil, err
	}

	rekor := sgsign.NewRekor(&sgsign.RekorOptions{
		Client:  rc.Entries,
		Timeout: 90 * time.Second,
	})
	if err := rekor.GetTransparencyLogEntry(ctx, verifierPEM, pb); err != nil {
		return nil, err
	}
	if entries := pb.GetVerificationMaterial().GetTlogEntries(); len(entries) > 0 {
		return entries[0], nil
	}
	return nil, errors.New("transparency log returned no entry")
}

// newProtobufBundle assembles a Sigstore v0.3 protobuf bundle carrying the
// Fulcio certificate (keyless) or SHA-256 public-key hint (key-based), optional
// transparency log entry, and SHA-256 message signature.
func newProtobufBundle(sign *signer, sig, digest []byte, tle *protorekor.TransparencyLogEntry) (*protobundle.Bundle, error) {
	vm := &protobundle.VerificationMaterial{}
	if sign.cert != nil {
		certs, err := cryptoutils.UnmarshalCertificatesFromPEM(sign.cert)
		if err != nil {
			return nil, fmt.Errorf("parsing signing certificate: %w", err)
		}
		if len(certs) == 0 {
			return nil, errors.New("signing certificate is empty")
		}
		vm.Content = &protobundle.VerificationMaterial_Certificate{
			Certificate: &protocommon.X509Certificate{
				RawBytes: certs[0].Raw,
			},
		}
	} else {
		pub, err := sign.sv.PublicKey()
		if err != nil {
			return nil, fmt.Errorf("getting public key: %w", err)
		}
		pkixPub, err := x509.MarshalPKIXPublicKey(pub)
		if err != nil {
			return nil, fmt.Errorf("marshaling public key: %w", err)
		}
		hashed := sha256.Sum256(pkixPub)
		vm.Content = &protobundle.VerificationMaterial_PublicKey{
			PublicKey: &protocommon.PublicKeyIdentifier{
				Hint: base64.StdEncoding.EncodeToString(hashed[:]),
			},
		}
	}
	if tle != nil {
		vm.TlogEntries = []*protorekor.TransparencyLogEntry{tle}
	}

	return &protobundle.Bundle{
		MediaType:            cbundle.BundleV03MediaType,
		VerificationMaterial: vm,
		Content: &protobundle.Bundle_MessageSignature{
			MessageSignature: &protocommon.MessageSignature{
				MessageDigest: &protocommon.HashOutput{
					Algorithm: protocommon.HashAlgorithm_SHA2_256,
					Digest:    digest,
				},
				Signature: sig,
			},
		},
	}, nil
}

// rekorBundleFromTLE converts a protobuf TransparencyLogEntry into cosign's
// legacy RekorBundle annotation format, encoding the canonicalized body as a
// base64 string as expected by cosign's offline bundle verifier.
func rekorBundleFromTLE(entry *protorekor.TransparencyLogEntry) *cbundle.RekorBundle {
	if entry == nil {
		return nil
	}
	var set []byte
	if ip := entry.GetInclusionPromise(); ip != nil {
		set = ip.GetSignedEntryTimestamp()
	}
	if len(set) == 0 {
		return nil
	}
	return &cbundle.RekorBundle{
		SignedEntryTimestamp: set,
		Payload: cbundle.RekorPayload{
			Body:           base64.StdEncoding.EncodeToString(entry.GetCanonicalizedBody()),
			IntegratedTime: entry.GetIntegratedTime(),
			LogIndex:       entry.GetLogIndex(),
			LogID:          hex.EncodeToString(entry.GetLogId().GetKeyId()),
		},
	}
}

// lookupReferrerSignatureDigest finds the signature referrer manifest that
// carries the payload layer just signed, and returns its manifest digest.
// Matching on the payload blob digest (not on artifact type or ordering)
// keeps this correct when re-signing with additional keys, and robust to
// registries that omit artifactType from referrer listings.
func (p *Plugin) lookupReferrerSignatureDigest(digest name.Digest, opts []remote.Option, payloadDigest string) (string, error) {
	idx, err := remote.Referrers(digest, opts...)
	if err != nil {
		return "", mapRegistryError("sign: listing referrers", err)
	}
	manifest, err := idx.IndexManifest()
	if err != nil {
		return "", fmt.Errorf("reading referrers index: %w", err)
	}
	for _, m := range manifest.Manifests {
		child, gerr := remote.Get(digest.Digest(m.Digest.String()), opts...)
		if gerr != nil {
			continue
		}
		if containsLayer(child.Manifest, payloadDigest) {
			return m.Digest.String(), nil
		}
	}
	return "", fmt.Errorf("signature referrer for payload %s not found after write", payloadDigest)
}

// lookupLegacySignatureDigest returns the digest of the signature image the
// legacy write just updated, verifying our payload layer is present.
func (p *Plugin) lookupLegacySignatureDigest(digest name.Digest, ociOpts []ociremote.Option, opts []remote.Option, payloadDigest string) (string, error) {
	sigTag, err := ociremote.SignatureTag(digest, ociOpts...)
	if err != nil {
		return "", fmt.Errorf("resolving signature tag: %w", err)
	}
	desc, err := remote.Get(sigTag, opts...)
	if err != nil {
		return "", mapRegistryError("sign: reading back signature tag", err)
	}
	if !containsLayer(desc.Manifest, payloadDigest) {
		return "", fmt.Errorf("signature layer not present in signature tag %q", sigTag.String())
	}
	return desc.Digest.String(), nil
}

// containsLayer reports whether a raw manifest JSON references payloadDigest.
func containsLayer(rawManifest []byte, payloadDigest string) bool {
	var m v1.Manifest
	if err := json.Unmarshal(rawManifest, &m); err != nil {
		return false
	}
	for _, l := range m.Layers {
		if l.Digest.String() == payloadDigest {
			return true
		}
	}
	return false
}

// ephemeralKeypair adapts an ephemeral ECDSA P-256 key and its SignerVerifier
// to sigstore-go's Keypair interface for Fulcio certificate requests.
type ephemeralKeypair struct {
	privKey *ecdsa.PrivateKey
	sv      signature.SignerVerifier
	hint    []byte
}

func newEphemeralKeypair() (*ephemeralKeypair, error) {
	privKey, err := pkgcosign.GeneratePrivateKey()
	if err != nil {
		return nil, fmt.Errorf("generating ephemeral key: %w", err)
	}
	sv, err := signature.LoadECDSASignerVerifier(privKey, crypto.SHA256)
	if err != nil {
		return nil, fmt.Errorf("initializing ephemeral signer: %w", err)
	}
	pkixPub, err := x509.MarshalPKIXPublicKey(&privKey.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("marshaling ephemeral public key: %w", err)
	}
	hashed := sha256.Sum256(pkixPub)
	return &ephemeralKeypair{
		privKey: privKey,
		sv:      sv,
		hint:    []byte(base64.StdEncoding.EncodeToString(hashed[:])),
	}, nil
}

func (k *ephemeralKeypair) GetHashAlgorithm() protocommon.HashAlgorithm {
	return protocommon.HashAlgorithm_SHA2_256
}

func (k *ephemeralKeypair) GetSigningAlgorithm() protocommon.PublicKeyDetails {
	return protocommon.PublicKeyDetails_PKIX_ECDSA_P256_SHA_256
}

func (k *ephemeralKeypair) GetHint() []byte {
	return k.hint
}

func (k *ephemeralKeypair) GetKeyAlgorithm() string {
	return "ECDSA"
}

func (k *ephemeralKeypair) GetPublicKey() crypto.PublicKey {
	return &k.privKey.PublicKey
}

func (k *ephemeralKeypair) GetPublicKeyPem() (string, error) {
	pemBytes, err := cryptoutils.MarshalPublicKeyToPEM(&k.privKey.PublicKey)
	if err != nil {
		return "", err
	}
	return string(pemBytes), nil
}

func (k *ephemeralKeypair) SignData(ctx context.Context, data []byte) ([]byte, []byte, error) {
	digest := sha256.Sum256(data)
	sig, err := k.sv.SignMessage(bytes.NewReader(data), signatureoptions.WithContext(ctx))
	if err != nil {
		return nil, nil, err
	}
	return sig, digest[:], nil
}

// buildSigner constructs the signing identity: a key from the key reference,
// or an ephemeral key certified by Fulcio for keyless signing.
func (p *Plugin) buildSigner(ctx context.Context, id *signIdentity) (*signer, error) {
	if !id.keyless {
		sv, err := sigs.SignerVerifierFromKeyRef(ctx, id.key, passFunc, nil)
		if err != nil {
			return nil, fmt.Errorf("loading key %q: %w", id.key, err)
		}
		return &signer{sv: sv}, nil
	}

	idToken, err := p.oidcToken(ctx, id.oidcHandler)
	if err != nil {
		return nil, fmt.Errorf("getting OIDC identity: %w", err)
	}

	kp, err := newEphemeralKeypair()
	if err != nil {
		return nil, err
	}

	baseURL, err := validateFulcioURL(id.fulcioURL)
	if err != nil {
		return nil, fmt.Errorf("getting certificate from Fulcio: %w", err)
	}

	chainTransport := &fulcioChainTransport{}
	fulcioProvider := sgsign.NewFulcio(&sgsign.FulcioOptions{
		BaseURL:   baseURL,
		Timeout:   30 * time.Second,
		Retries:   1,
		Transport: chainTransport,
		UserAgent: cosignopts.UserAgent(),
	})
	certDER, err := fulcioProvider.GetCertificate(ctx, kp, &sgsign.CertificateProviderOptions{
		IDToken: idToken,
	})
	if err != nil {
		return nil, fmt.Errorf("getting certificate from Fulcio: %w", err)
	}

	leafCert, err := x509.ParseCertificate(certDER)
	if err != nil {
		return nil, fmt.Errorf("getting certificate from Fulcio: parsing leaf certificate: %w", err)
	}
	if err := cryptoutils.EqualKeys(leafCert.PublicKey, kp.GetPublicKey()); err != nil {
		return nil, fmt.Errorf("getting certificate from Fulcio: certificate public key does not match ephemeral key: %w", err)
	}

	certPEM, err := cryptoutils.MarshalCertificateToPEM(leafCert)
	if err != nil {
		return nil, fmt.Errorf("getting certificate from Fulcio: marshaling certificate: %w", err)
	}

	respChain, err := parseFulcioChainCerts(chainTransport.responseBody())
	if err != nil {
		return nil, fmt.Errorf("getting certificate from Fulcio: %w", err)
	}
	var chainPEM []byte
	if id.skipFulcioVerify {
		if len(respChain) > 0 {
			chainPEM, err = cryptoutils.MarshalCertificatesToPEM(respChain)
			if err != nil {
				return nil, fmt.Errorf("getting certificate from Fulcio: marshaling certificate chain: %w", err)
			}
		}
	} else {
		chain, err := verifyFulcioCertificate(ctx, leafCert, respChain, p.trustedMaterial)
		if err != nil {
			return nil, fmt.Errorf("getting certificate from Fulcio: %w", err)
		}
		if len(chain) > 1 {
			chainPEM, err = cryptoutils.MarshalCertificatesToPEM(chain[1:])
			if err != nil {
				return nil, fmt.Errorf("getting certificate from Fulcio: marshaling certificate chain: %w", err)
			}
		}
	}

	return &signer{sv: kp.sv, cert: certPEM, chain: chainPEM}, nil
}

const maxFulcioResponseBytes = 1 << 20

// fulcioChainTransport wraps http.DefaultTransport so buildSigner can extract
// the intermediate/root certificate chain from Fulcio's /api/v2/signingCert
// response alongside sigstore-go's leaf-only GetCertificate call.
type fulcioChainTransport struct {
	mu   sync.Mutex
	body []byte
}

func (t *fulcioChainTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := http.DefaultTransport.RoundTrip(req)
	if err != nil || resp.StatusCode != http.StatusOK || resp.Body == nil {
		return resp, err
	}
	raw, readErr := io.ReadAll(io.LimitReader(resp.Body, maxFulcioResponseBytes))
	_ = resp.Body.Close()
	if readErr != nil {
		return nil, readErr
	}
	t.mu.Lock()
	t.body = raw
	t.mu.Unlock()
	resp.Body = io.NopCloser(bytes.NewReader(raw))
	return resp, nil
}

func (t *fulcioChainTransport) responseBody() []byte {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.body
}

// parseFulcioChainCerts extracts all certificates following the leaf
// certificate from a Fulcio /api/v2/signingCert JSON response body.
func parseFulcioChainCerts(raw []byte) ([]*x509.Certificate, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	var resp struct {
		SignedCertificateEmbeddedSct struct {
			Chain struct {
				Certificates []string `json:"certificates"`
			} `json:"chain"`
		} `json:"signedCertificateEmbeddedSct"`
		SignedCertificateDetachedSct struct {
			Chain struct {
				Certificates []string `json:"certificates"`
			} `json:"chain"`
		} `json:"signedCertificateDetachedSct"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return nil, fmt.Errorf("decoding Fulcio response: %w", err)
	}

	var rawCerts []string
	switch {
	case len(resp.SignedCertificateEmbeddedSct.Chain.Certificates) > 0:
		rawCerts = resp.SignedCertificateEmbeddedSct.Chain.Certificates
	case len(resp.SignedCertificateDetachedSct.Chain.Certificates) > 0:
		rawCerts = resp.SignedCertificateDetachedSct.Chain.Certificates
	default:
		return nil, nil
	}

	var certs []*x509.Certificate
	for _, entry := range rawCerts {
		rest := []byte(entry)
		for len(bytes.TrimSpace(rest)) > 0 {
			var block *pem.Block
			block, rest = pem.Decode(rest)
			if block == nil {
				return nil, errors.New("decoding Fulcio certificate chain PEM")
			}
			if block.Type != "CERTIFICATE" {
				return nil, fmt.Errorf("unexpected PEM block type %q in Fulcio certificate chain", block.Type)
			}
			cert, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				return nil, fmt.Errorf("parsing Fulcio chain certificate: %w", err)
			}
			certs = append(certs, cert)
		}
	}
	if len(certs) <= 1 {
		return nil, nil
	}
	return certs[1:], nil
}

// validateFulcioURL checks that fulcioURL parses as an http(s) endpoint with a
// non-empty host and strips trailing slashes before API path concatenation.
func validateFulcioURL(fulcioURL string) (string, error) {
	parsed, err := url.Parse(fulcioURL)
	if err != nil {
		return "", fmt.Errorf("invalid fulcio_url %q: %w", fulcioURL, err)
	}
	if (parsed.Scheme != "https" && parsed.Scheme != "http") || parsed.Host == "" {
		return "", fmt.Errorf("invalid fulcio_url %q: scheme must be http or https with a non-empty host", fulcioURL)
	}
	return strings.TrimRight(fulcioURL, "/"), nil
}

// verifyFulcioCertificate verifies that leafCert chains to a trusted Fulcio CA
// with code-signing EKU, is currently within its validity window, and carries a
// valid embedded Signed Certificate Timestamp (SCT) signed by a trusted CT log.
// It prefers sigstore-go's TUF trusted_root.json unless custom root or CT log
// environment overrides are active, falling back to cosign's legacy TUF targets
// when trusted_root.json is unavailable on a custom mirror.
func verifyFulcioCertificate(ctx context.Context, leafCert *x509.Certificate, respChain []*x509.Certificate, tm sgroot.TrustedMaterial) ([]*x509.Certificate, error) {
	certCopy := *leafCert
	now := time.Now()
	if tm != nil {
		_, chain, err := pkgcosign.ValidateAndUnpackCertWithIntermediates(&certCopy, &pkgcosign.CheckOpts{
			TrustedMaterial: tm,
		}, nil)
		if err != nil {
			return nil, fmt.Errorf("verifying Fulcio certificate: %w", err)
		}
		if err := pkgcosign.CheckExpiry(&certCopy, chain[1:], now); err != nil {
			return nil, fmt.Errorf("verifying Fulcio certificate expiry: %w", err)
		}
		return chain, nil
	}

	hasCustomEnv := cosignenv.Getenv(cosignenv.VariableSigstoreRootFile) != "" ||
		cosignenv.Getenv(cosignenv.VariableSigstoreCTLogPublicKeyFile) != ""
	if !hasCustomEnv {
		liveTM, err := pkgcosign.TrustedRoot()
		if err == nil {
			_, chain, verr := pkgcosign.ValidateAndUnpackCertWithIntermediates(&certCopy, &pkgcosign.CheckOpts{
				TrustedMaterial: liveTM,
			}, nil)
			if verr != nil {
				return nil, fmt.Errorf("verifying Fulcio certificate: %w", verr)
			}
			if err := pkgcosign.CheckExpiry(&certCopy, chain[1:], now); err != nil {
				return nil, fmt.Errorf("verifying Fulcio certificate expiry: %w", err)
			}
			return chain, nil
		}
	}

	roots, intermediates, err := loadFulcioRoots()
	if err != nil {
		return nil, err
	}
	if len(respChain) > 0 {
		var merged *x509.CertPool
		for _, c := range respChain {
			if !bytes.Equal(c.RawSubject, c.RawIssuer) {
				if merged == nil {
					if intermediates != nil {
						merged = intermediates.Clone()
					} else {
						merged = x509.NewCertPool()
					}
				}
				merged.AddCert(c)
			}
		}
		if merged != nil {
			intermediates = merged
		}
	}
	ctLogPubs, err := pkgcosign.GetCTLogPubs(ctx)
	if err != nil {
		return nil, fmt.Errorf("getting CTFE public keys: %w", err)
	}
	co := &pkgcosign.CheckOpts{
		RootCerts:         roots,
		IntermediateCerts: intermediates,
		CTLogPubKeys:      ctLogPubs,
	}
	_, chain, err := pkgcosign.ValidateAndUnpackCertWithIntermediates(&certCopy, co, intermediates)
	if err != nil {
		return nil, fmt.Errorf("verifying Fulcio certificate: %w", err)
	}
	if err := pkgcosign.CheckExpiry(&certCopy, chain[1:], now); err != nil {
		return nil, fmt.Errorf("verifying Fulcio certificate expiry: %w", err)
	}
	return chain, nil
}

// loadFulcioRoots returns the Fulcio root and intermediate certificate pools.
// When SIGSTORE_ROOT_FILE is set it reads and parses that PEM file directly on
// each call so long-lived plugin servers and tests do not freeze a single path
// behind cosign's process-wide sync.Once; otherwise it uses cosign's TUF pools.
func loadFulcioRoots() (*x509.CertPool, *x509.CertPool, error) {
	if rootFile := cosignenv.Getenv(cosignenv.VariableSigstoreRootFile); rootFile != "" {
		raw, err := os.ReadFile(filepath.Clean(rootFile)) //nolint:gosec // operator-configured SIGSTORE_ROOT_FILE trust root
		if err != nil {
			return nil, nil, fmt.Errorf("getting Fulcio roots: reading %q: %w", rootFile, err)
		}
		certs, err := cryptoutils.UnmarshalCertificatesFromPEM(raw)
		if err != nil {
			return nil, nil, fmt.Errorf("getting Fulcio roots: parsing %q: %w", rootFile, err)
		}
		rootPool := x509.NewCertPool()
		var intermediatePool *x509.CertPool
		hasRoot := false
		for _, c := range certs {
			if bytes.Equal(c.RawSubject, c.RawIssuer) {
				rootPool.AddCert(c)
				hasRoot = true
			} else {
				if intermediatePool == nil {
					intermediatePool = x509.NewCertPool()
				}
				intermediatePool.AddCert(c)
			}
		}
		if !hasRoot {
			return nil, nil, fmt.Errorf("getting Fulcio roots: no self-signed root certificate found in %q", rootFile)
		}
		return rootPool, intermediatePool, nil
	}

	roots, err := fulciocli.GetRoots()
	if err != nil {
		return nil, nil, fmt.Errorf("getting Fulcio roots: %w", err)
	}
	intermediates, err := fulciocli.GetIntermediates()
	if err != nil {
		return nil, nil, fmt.Errorf("getting Fulcio intermediates: %w", err)
	}
	return roots, intermediates, nil
}

// oidcToken sources an OIDC identity token for keyless signing. Ambient
// providers (SIGSTORE_ID_TOKEN, GitHub Actions, SPIFFE, ...) are preferred;
// an explicit oidc_handler falls back to the host auth broker's token, which
// only works against a Fulcio that trusts that handler's issuer (see README).
func (p *Plugin) oidcToken(ctx context.Context, handler string) (string, error) {
	var providerErr error
	if providers.Enabled(ctx) {
		tok, err := providers.Provide(ctx, "sigstore")
		if err == nil && tok != "" {
			return tok, nil
		}
		providerErr = err
	}

	if handler != "" {
		hc := sdkplugin.HostClientFromContext(ctx)
		if hc == nil {
			return "", fmt.Errorf("oidc_handler %q requires the host auth broker, which is unavailable in this context", handler)
		}
		resp, err := hc.GetAuthToken(ctx, handler, p.scope, 60, false)
		if err != nil {
			return "", fmt.Errorf("host auth broker (%s): %w", handler, err)
		}
		if resp.AccessToken == "" {
			return "", fmt.Errorf("host auth broker (%s) returned an empty token", handler)
		}
		return resp.AccessToken, nil
	}

	detail := "no ambient OIDC provider is enabled (set SIGSTORE_ID_TOKEN, run inside GitHub Actions/SPIFFE, ...) and no oidc_handler is configured"
	if providerErr != nil {
		detail = fmt.Sprintf("ambient OIDC provider failed: %v; %s", providerErr, detail)
	}
	return "", errors.New(detail)
}

// parseSignIdentity resolves and validates the signing-identity inputs the
// sign and sign-blob operations share: key vs keyless selection, the Fulcio
// and Rekor endpoints, and the transparency-log upload decision. It performs
// no I/O so validation errors are deterministic.
func parseSignIdentity(input map[string]any) (*signIdentity, error) {
	id := &signIdentity{}
	id.key, _ = input["key"].(string)
	if err := validateKeyRef(id.key); err != nil {
		return nil, err
	}
	id.oidcHandler, _ = input["oidc_handler"].(string)
	id.rekorURL, _ = input["rekor_url"].(string)

	if raw, ok := input["keyless"]; ok {
		b, err := toBool(raw)
		if err != nil {
			return nil, fmt.Errorf("invalid keyless: %w", err)
		}
		if b && id.key != "" {
			return nil, fmt.Errorf("set only one of key or keyless, not both")
		}
		if !b && id.key == "" {
			return nil, fmt.Errorf("keyless: false requires a key")
		}
		id.keyless = b
	} else {
		id.keyless = id.key == ""
	}

	if id.keyless {
		id.fulcioURL, _ = input["fulcio_url"].(string)
		if id.fulcioURL == "" {
			return nil, fmt.Errorf("fulcio_url is required for keyless signing")
		}
		if raw, ok := input["fulcio_insecure_skip_verify"]; ok {
			b, err := toBool(raw)
			if err != nil {
				return nil, fmt.Errorf("invalid fulcio_insecure_skip_verify: %w", err)
			}
			id.skipFulcioVerify = b
		}
	}

	if raw, ok := input["tlog_upload"]; ok {
		b, err := toBool(raw)
		if err != nil {
			return nil, fmt.Errorf("invalid tlog_upload: %w", err)
		}
		id.tlogUpload = b
	} else {
		id.tlogUpload = id.keyless || id.rekorURL != ""
	}
	if id.tlogUpload && id.rekorURL == "" {
		return nil, fmt.Errorf("tlog_upload requires a rekor_url (no endpoint is hardcoded)")
	}

	return id, nil
}

// parseSignConfig resolves and validates the sign operation inputs. It
// performs no I/O so validation errors are deterministic.
func parseSignConfig(input map[string]any) (*signConfig, error) {
	refStr, err := requireString(input, "ref")
	if err != nil {
		return nil, err
	}

	cfg := &signConfig{ref: refStr}

	id, err := parseSignIdentity(input)
	if err != nil {
		return nil, err
	}
	cfg.signIdentity = *id

	mode, _ := input["referrers_mode"].(string)
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "", ReferrersModeOCI11:
		cfg.referrersMode = ReferrersModeOCI11
	case ReferrersModeLegacy:
		cfg.referrersMode = ReferrersModeLegacy
	default:
		return nil, fmt.Errorf("invalid referrers_mode %q: expected %q or %q", mode, ReferrersModeOCI11, ReferrersModeLegacy)
	}

	if raw, ok := input["annotations"]; ok {
		anns, err := coerceStringMap(raw)
		if err != nil {
			return nil, fmt.Errorf("field \"annotations\": %w", err)
		}
		cfg.annotations = anns
	}

	recursive, err := wantRecursive(input)
	if err != nil {
		return nil, err
	}
	cfg.recursive = recursive

	return cfg, nil
}

// wantRecursive reports whether the recursive input is set.
func wantRecursive(input map[string]any) (bool, error) {
	raw, ok := input["recursive"]
	if !ok {
		return false, nil
	}
	b, err := toBool(raw)
	if err != nil {
		return false, fmt.Errorf("invalid recursive: %w", err)
	}
	return b, nil
}

// payloadAnnotations converts resolved annotations to the payload map shape.
func payloadAnnotations(anns map[string]string) map[string]any {
	if len(anns) == 0 {
		return nil
	}
	m := make(map[string]any, len(anns))
	for k, v := range anns {
		m[k] = v
	}
	return m
}

// tlogEntryURL builds a link to the Rekor entry for the transparency log index.
func tlogEntryURL(rekorURL string, index int64) string {
	return strings.TrimSuffix(rekorURL, "/") + "/api/v1/log/entries?logIndex=" + strconv.FormatInt(index, 10)
}

// getKeychain returns the configured keychain, defaulting to the default keychain.
func (p *Plugin) getKeychain(ctx context.Context) authn.Keychain {
	return buildKeychain(ctx, p.binaryName, p.registry, p.username, p.password, p.authHandler, p.scope)
}

// remoteOptions returns the standard remote options for registry interactions.
func (p *Plugin) remoteOptions(ctx context.Context, opts ...remote.Option) []remote.Option {
	base := []remote.Option{
		remote.WithAuthFromKeychain(p.getKeychain(ctx)),
		remote.WithContext(ctx),
	}
	return append(base, opts...)
}

// parseReference wraps name.ParseReference with insecure support and
// friendlier tag validation errors.
func (p *Plugin) parseReference(ref string) (name.Reference, error) {
	var opts []name.Option
	if p.insecure {
		opts = append(opts, name.Insecure)
	}
	parsed, err := name.ParseReference(ref, opts...)
	if err != nil {
		if strings.Contains(ref, "+") {
			return nil, fmt.Errorf("parsing reference %q: tags cannot contain '+' (try replacing with '-'): %w", ref, err)
		}
		return nil, fmt.Errorf("parsing reference %q: %w", ref, err)
	}
	return parsed, nil
}
