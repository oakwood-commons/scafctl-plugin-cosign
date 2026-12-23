package cosign

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math"
	"math/big"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	ggcRemote "github.com/google/go-containerregistry/pkg/v1/remote"
	pkgcosign "github.com/sigstore/cosign/v3/pkg/cosign"
	ociremote "github.com/sigstore/cosign/v3/pkg/oci/remote"
	protocommon "github.com/sigstore/protobuf-specs/gen/pb-go/common/v1"
	protorekor "github.com/sigstore/protobuf-specs/gen/pb-go/rekor/v1"
	"github.com/sigstore/rekor/pkg/generated/models"
	rekorutil "github.com/sigstore/rekor/pkg/util"
	sgroot "github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore/pkg/cryptoutils"
	"github.com/sigstore/sigstore/pkg/signature"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var (
	oidOIDCIssuerV1 = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 1}
	oidCTSCTList    = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 11129, 2, 4, 2}
)

// testFulcioBehavior controls certificate generation in the in-process Fulcio test server.
type testFulcioBehavior struct {
	omitSCT        bool
	overrideCTKey  *ecdsa.PrivateKey
	overridePubKey crypto.PublicKey
	untrustedCA    bool
	expiredLeaf    bool
	futureLeaf     bool
}

// testSigstoreStack runs an in-process Fulcio v2 server and Rekor v1 server
// backed by generated root/intermediate CAs, a CT log key, and a Rekor log key.
type testSigstoreStack struct {
	rootCert      *x509.Certificate
	rootKey       *ecdsa.PrivateKey
	interCert     *x509.Certificate
	interKey      *ecdsa.PrivateKey
	ctLogKey      *ecdsa.PrivateKey
	rekorKey      *ecdsa.PrivateKey
	trustedRoot   *sgroot.TrustedRoot
	fulcioSrv     *httptest.Server
	rekorSrv      *httptest.Server
	issuer        string
	subject       string
	nextLogIndex  atomic.Int64
	fulcioOptions testFulcioBehavior
}

func newTestSigstoreStack(t *testing.T, opts testFulcioBehavior) *testSigstoreStack {
	t.Helper()

	now := time.Now()

	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	rootTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test-fulcio-root", Organization: []string{"example.org"}},
		NotBefore:             now.Add(-2 * time.Hour),
		NotAfter:              now.Add(2 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTmpl, rootTmpl, &rootKey.PublicKey, rootKey)
	require.NoError(t, err)
	rootCert, err := x509.ParseCertificate(rootDER)
	require.NoError(t, err)

	interKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	interTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "test-fulcio-intermediate", Organization: []string{"example.org"}},
		NotBefore:             now.Add(-1 * time.Hour),
		NotAfter:              now.Add(2 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	interDER, err := x509.CreateCertificate(rand.Reader, interTmpl, rootCert, &interKey.PublicKey, rootKey)
	require.NoError(t, err)
	interCert, err := x509.ParseCertificate(interDER)
	require.NoError(t, err)

	ctLogKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	rekorKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	ctLogIDBytes := mustLogIDBytes(t, &ctLogKey.PublicKey)
	ctLogIDHex := hex.EncodeToString(ctLogIDBytes[:])
	rekorLogIDBytes := mustLogIDBytes(t, &rekorKey.PublicKey)
	rekorLogIDHex := hex.EncodeToString(rekorLogIDBytes[:])

	fulcioCA := &sgroot.FulcioCertificateAuthority{
		Root:                rootCert,
		Intermediates:       []*x509.Certificate{interCert},
		ValidityPeriodStart: now.Add(-2 * time.Hour),
		ValidityPeriodEnd:   now.Add(2 * time.Hour),
		URI:                 "https://fulcio.example.org",
	}
	ctLogs := map[string]*sgroot.TransparencyLog{
		ctLogIDHex: {
			BaseURL:             "https://ctfe.example.org",
			ID:                  ctLogIDBytes[:],
			HashFunc:            crypto.SHA256,
			PublicKey:           &ctLogKey.PublicKey,
			SignatureHashFunc:   crypto.SHA256,
			ValidityPeriodStart: now.Add(-2 * time.Hour),
			ValidityPeriodEnd:   now.Add(2 * time.Hour),
		},
	}
	rekorLogs := map[string]*sgroot.TransparencyLog{
		rekorLogIDHex: {
			BaseURL:             "https://rekor.example.org",
			ID:                  rekorLogIDBytes[:],
			HashFunc:            crypto.SHA256,
			PublicKey:           &rekorKey.PublicKey,
			SignatureHashFunc:   crypto.SHA256,
			ValidityPeriodStart: now.Add(-2 * time.Hour),
			ValidityPeriodEnd:   now.Add(2 * time.Hour),
		},
	}

	tr, err := sgroot.NewTrustedRoot(
		sgroot.TrustedRootMediaType01,
		[]sgroot.CertificateAuthority{fulcioCA},
		ctLogs,
		nil,
		rekorLogs,
	)
	require.NoError(t, err)

	stack := &testSigstoreStack{
		rootCert:      rootCert,
		rootKey:       rootKey,
		interCert:     interCert,
		interKey:      interKey,
		ctLogKey:      ctLogKey,
		rekorKey:      rekorKey,
		trustedRoot:   tr,
		issuer:        "https://issuer.example.org",
		subject:       "signer@example.org",
		fulcioOptions: opts,
	}

	stack.fulcioSrv = httptest.NewServer(http.HandlerFunc(stack.handleFulcio))
	t.Cleanup(stack.fulcioSrv.Close)

	stack.rekorSrv = httptest.NewServer(http.HandlerFunc(stack.handleRekor))
	t.Cleanup(stack.rekorSrv.Close)

	return stack
}

func mustLogIDBytes(t *testing.T, pub crypto.PublicKey) [sha256.Size]byte {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(pub)
	require.NoError(t, err)
	return sha256.Sum256(der)
}

// idToken returns an unsigned JWT carrying the configured subject and issuer claims.
func (s *testSigstoreStack) idToken(t *testing.T) string {
	t.Helper()
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none"}`))
	claimsJSON, err := json.Marshal(map[string]any{
		"sub": s.subject,
		"iss": s.issuer,
		"aud": "sigstore",
	})
	require.NoError(t, err)
	payload := base64.RawURLEncoding.EncodeToString(claimsJSON)
	return header + "." + payload + ".sig"
}

func (s *testSigstoreStack) writeTrustedRootFile(t *testing.T) string {
	t.Helper()
	raw, err := s.trustedRoot.MarshalJSON()
	require.NoError(t, err)
	return writeBlobFile(t, "trusted_root.json", string(raw))
}

func (s *testSigstoreStack) handleFulcio(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost || r.URL.Path != "/api/v2/signingCert" {
		http.Error(w, "unexpected endpoint", http.StatusNotFound)
		return
	}
	if !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") {
		http.Error(w, "missing bearer token", http.StatusUnauthorized)
		return
	}

	body, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	var req struct {
		PublicKeyRequest struct {
			PublicKey struct {
				Algorithm string `json:"algorithm"`
				Content   string `json:"content"`
			} `json:"publicKey"`
			ProofOfPossession string `json:"proofOfPossession"`
		} `json:"publicKeyRequest"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	pubKey, err := cryptoutils.UnmarshalPEMToPublicKey([]byte(req.PublicKeyRequest.PublicKey.Content))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if s.fulcioOptions.overridePubKey != nil {
		pubKey = s.fulcioOptions.overridePubKey
	}

	signingInterCert := s.interCert
	signingInterKey := s.interKey
	signingRootCert := s.rootCert
	if s.fulcioOptions.untrustedCA {
		rogueRootKey, gerr := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if gerr != nil {
			http.Error(w, gerr.Error(), http.StatusInternalServerError)
			return
		}
		rogueTmpl := &x509.Certificate{
			SerialNumber:          big.NewInt(99),
			Subject:               pkix.Name{CommonName: "untrusted-fulcio-ca"},
			NotBefore:             time.Now().Add(-time.Hour),
			NotAfter:              time.Now().Add(time.Hour),
			KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
			ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
			BasicConstraintsValid: true,
			IsCA:                  true,
		}
		rogueDER, cerr := x509.CreateCertificate(rand.Reader, rogueTmpl, rogueTmpl, &rogueRootKey.PublicKey, rogueRootKey)
		if cerr != nil {
			http.Error(w, cerr.Error(), http.StatusInternalServerError)
			return
		}
		rogueCert, perr := x509.ParseCertificate(rogueDER)
		if perr != nil {
			http.Error(w, perr.Error(), http.StatusInternalServerError)
			return
		}
		signingInterCert = rogueCert
		signingInterKey = rogueRootKey
		signingRootCert = rogueCert
	}

	now := time.Now().Truncate(time.Second)
	baseExts := []pkix.Extension{{
		Id:    oidOIDCIssuerV1,
		Value: []byte(s.issuer),
	}}
	notBefore := now.Add(-1 * time.Minute)
	notAfter := now.Add(10 * time.Minute)
	switch {
	case s.fulcioOptions.expiredLeaf:
		notBefore = now.Add(-20 * time.Minute)
		notAfter = now.Add(-5 * time.Minute)
	case s.fulcioOptions.futureLeaf:
		notBefore = now.Add(10 * time.Minute)
		notAfter = now.Add(20 * time.Minute)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber:    big.NewInt(100),
		EmailAddresses:  []string{s.subject},
		NotBefore:       notBefore,
		NotAfter:        notAfter,
		KeyUsage:        x509.KeyUsageDigitalSignature,
		ExtKeyUsage:     []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
		ExtraExtensions: baseExts,
	}

	if !s.fulcioOptions.omitSCT {
		precertDER, cerr := x509.CreateCertificate(rand.Reader, leafTmpl, signingInterCert, pubKey, signingInterKey)
		if cerr != nil {
			http.Error(w, cerr.Error(), http.StatusInternalServerError)
			return
		}
		precert, perr := x509.ParseCertificate(precertDER)
		if perr != nil {
			http.Error(w, perr.Error(), http.StatusInternalServerError)
			return
		}

		ctKey := s.ctLogKey
		if s.fulcioOptions.overrideCTKey != nil {
			ctKey = s.fulcioOptions.overrideCTKey
		}
		sctExt, serr := buildEmbeddedSCTExtension(precert.RawTBSCertificate, signingInterCert.RawSubjectPublicKeyInfo, ctKey, now)
		if serr != nil {
			http.Error(w, serr.Error(), http.StatusInternalServerError)
			return
		}
		leafTmpl.ExtraExtensions = append(append([]pkix.Extension{}, baseExts...), sctExt)
	}

	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, signingInterCert, pubKey, signingInterKey)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	leafPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}))
	interPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: signingInterCert.Raw}))
	rootPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: signingRootCert.Raw}))

	resp := map[string]any{
		"signedCertificateEmbeddedSct": map[string]any{
			"chain": map[string]any{
				"certificates": []string{leafPEM, interPEM, rootPEM},
			},
		},
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}

func writeUint16Prefixed(buf *bytes.Buffer, b []byte) error {
	n := len(b)
	if n > math.MaxUint16 {
		return fmt.Errorf("length %d exceeds uint16", n)
	}
	var lenBuf [2]byte
	binary.BigEndian.PutUint16(lenBuf[:], uint16(n))
	buf.Write(lenBuf[:])
	buf.Write(b)
	return nil
}

// buildEmbeddedSCTExtension signs a precertificate TBSCertificate per RFC 6962
// Section 3.2 and returns the X.509 SCT list extension.
func buildEmbeddedSCTExtension(tbsCert, issuerSPKI []byte, ctKey *ecdsa.PrivateKey, ts time.Time) (pkix.Extension, error) {
	ms := ts.UnixMilli()
	if ms < 0 {
		return pkix.Extension{}, fmt.Errorf("negative timestamp %d", ms)
	}
	tsMillis := uint64(ms)
	issuerKeyHash := sha256.Sum256(issuerSPKI)

	tbsLen := len(tbsCert)
	if tbsLen > 0xffffff || tbsLen > math.MaxUint32 {
		return pkix.Extension{}, fmt.Errorf("tbsCert length %d exceeds uint24", tbsLen)
	}
	var tbsLenBuf [4]byte
	binary.BigEndian.PutUint32(tbsLenBuf[:], uint32(tbsLen))

	var sigInput bytes.Buffer
	sigInput.WriteByte(0) // sct_version = v1 (0)
	sigInput.WriteByte(0) // signature_type = certificate_timestamp (0)
	var tsBuf [8]byte
	binary.BigEndian.PutUint64(tsBuf[:], tsMillis)
	sigInput.Write(tsBuf[:])
	sigInput.Write([]byte{0, 1}) // entry_type = precert_entry (1)
	sigInput.Write(issuerKeyHash[:])
	sigInput.Write(tbsLenBuf[1:4])
	sigInput.Write(tbsCert)
	sigInput.Write([]byte{0, 0}) // extensions length = 0

	digest := sha256.Sum256(sigInput.Bytes())
	sctSig, err := ecdsa.SignASN1(rand.Reader, ctKey, digest[:])
	if err != nil {
		return pkix.Extension{}, err
	}

	pkixPub, err := x509.MarshalPKIXPublicKey(&ctKey.PublicKey)
	if err != nil {
		return pkix.Extension{}, err
	}
	logID := sha256.Sum256(pkixPub)

	var serializedSCT bytes.Buffer
	serializedSCT.WriteByte(0) // version v1
	serializedSCT.Write(logID[:])
	serializedSCT.Write(tsBuf[:])
	serializedSCT.Write([]byte{0, 0}) // empty extensions
	serializedSCT.WriteByte(4)        // SHA-256
	serializedSCT.WriteByte(3)        // ECDSA
	if err := writeUint16Prefixed(&serializedSCT, sctSig); err != nil {
		return pkix.Extension{}, err
	}

	var sctItem bytes.Buffer
	if err := writeUint16Prefixed(&sctItem, serializedSCT.Bytes()); err != nil {
		return pkix.Extension{}, err
	}

	var tlsList bytes.Buffer
	if err := writeUint16Prefixed(&tlsList, sctItem.Bytes()); err != nil {
		return pkix.Extension{}, err
	}

	extVal, err := asn1.Marshal(tlsList.Bytes())
	if err != nil {
		return pkix.Extension{}, err
	}
	return pkix.Extension{
		Id:    oidCTSCTList,
		Value: extVal,
	}, nil
}

func (s *testSigstoreStack) handleRekor(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost || r.URL.Path != "/api/v1/log/entries" {
		http.Error(w, "unexpected endpoint", http.StatusNotFound)
		return
	}

	entryBytes, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	// Canonicalize JSON via round-trip decode/encode so keys are deterministically sorted.
	var generic map[string]any
	if err := json.Unmarshal(entryBytes, &generic); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	canonicalBody, err := json.Marshal(generic)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	bodyB64 := base64.StdEncoding.EncodeToString(canonicalBody)

	leafHash := sha256.Sum256(append([]byte{0x00}, canonicalBody...))
	uuid := hex.EncodeToString(leafHash[:])
	rootHashHex := uuid

	pkixPub, err := x509.MarshalPKIXPublicKey(&s.rekorKey.PublicKey)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	rekorLogID := sha256.Sum256(pkixPub)
	rekorLogIDHex := hex.EncodeToString(rekorLogID[:])

	logIndex := s.nextLogIndex.Add(1)
	integratedTime := time.Now().Unix()
	treeSize := int64(1)
	entryIdx := int64(0)

	// RFC 8785 JCS canonical serialization of RekorPayload.
	canonicalPayload := fmt.Sprintf(`{"body":%q,"integratedTime":%d,"logID":%q,"logIndex":%d}`,
		bodyB64, integratedTime, rekorLogIDHex, logIndex)
	payloadDigest := sha256.Sum256([]byte(canonicalPayload))
	setSig, err := ecdsa.SignASN1(rand.Reader, s.rekorKey, payloadDigest[:])
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	rekorSV, err := signature.LoadECDSASignerVerifier(s.rekorKey, crypto.SHA256)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	checkpointBytes, err := rekorutil.CreateAndSignCheckpoint(
		r.Context(), "rekor.example.org", int64(1), uint64(1), leafHash[:], rekorSV,
	)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	checkpoint := string(checkpointBytes)

	respPayload := models.LogEntry{
		uuid: models.LogEntryAnon{
			Body:           bodyB64,
			IntegratedTime: &integratedTime,
			LogID:          &rekorLogIDHex,
			LogIndex:       &logIndex,
			Verification: &models.LogEntryAnonVerification{
				SignedEntryTimestamp: setSig,
				InclusionProof: &models.InclusionProof{
					Checkpoint: &checkpoint,
					Hashes:     []string{},
					LogIndex:   &entryIdx,
					RootHash:   &rootHashHex,
					TreeSize:   &treeSize,
				},
			},
		},
	}

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("ETag", uuid)
	w.Header().Set("Location", "/api/v1/log/entries/"+uuid)
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(respPayload)
}

func TestSign_Keyless_FulcioVerifiedWithRekor(t *testing.T) {
	stack := newTestSigstoreStack(t, testFulcioBehavior{})
	srv, p := setupRegistry(t)
	p.trustedMaterial = stack.trustedRoot

	ctx := context.Background()
	digest := pushRandomImage(t, srv, "myorg/myapp:v1")
	t.Setenv("SIGSTORE_ID_TOKEN", stack.idToken(t))

	data := sign(t, ctx, p, map[string]any{
		"operation":  OpSign,
		"ref":        registryRef(srv, "myorg/myapp:v1"),
		"fulcio_url": stack.fulcioSrv.URL + "/",
		"rekor_url":  stack.rekorSrv.URL,
	})

	assert.Equal(t, true, data["success"])
	assert.Equal(t, digest, data["digest"])
	assert.Contains(t, data["certificate"], "BEGIN CERTIFICATE")
	assert.Equal(t, int64(1), data["tlog_index"])
	assert.Equal(t, stack.rekorSrv.URL+"/api/v1/log/entries?logIndex=1", data["tlog_url"])

	// Verify the attached OCI 1.1 referrer signature with cosign's own library
	// against the test TrustedRoot and pinned OIDC identity/issuer.
	digestRef := mustParseDigestRef(t, srv, "myorg/myapp", digest)
	co := &pkgcosign.CheckOpts{
		TrustedMaterial:   stack.trustedRoot,
		ClaimVerifier:     pkgcosign.SimpleClaimVerifier,
		Offline:           true,
		ExperimentalOCI11: true,
		Identities: []pkgcosign.Identity{{
			Issuer:  stack.issuer,
			Subject: stack.subject,
		}},
		RegistryClientOpts: []ociremote.Option{
			ociremote.WithRemoteOptions(ggcRemote.WithContext(ctx)),
		},
	}
	sigs, bundleVerified, err := pkgcosign.VerifyImageSignatures(ctx, digestRef, co)
	require.NoError(t, err)
	require.Len(t, sigs, 1)
	assert.True(t, bundleVerified, "offline Rekor bundle must verify against TrustedRoot")
}

func TestSignBlob_Keyless_BundlesVerifyEndToEnd(t *testing.T) {
	stack := newTestSigstoreStack(t, testFulcioBehavior{})
	p := &Plugin{trustedMaterial: stack.trustedRoot}
	ctx := context.Background()
	t.Setenv("SIGSTORE_ID_TOKEN", stack.idToken(t))

	blob := "sha256sums-release-payload\n"
	blobPath := writeBlobFile(t, "SHA256SUMS", blob)
	trustedRootPath := stack.writeTrustedRootFile(t)

	t.Run("sigstore protobuf bundle", func(t *testing.T) {
		bundlePath := filepath.Join(t.TempDir(), "SHA256SUMS.sigstore.json")
		certPath := filepath.Join(t.TempDir(), "SHA256SUMS.cert.pem")

		data := signBlob(t, ctx, p, map[string]any{
			"path":               blobPath,
			"fulcio_url":         stack.fulcioSrv.URL,
			"rekor_url":          stack.rekorSrv.URL,
			"bundle":             bundlePath,
			"bundle_format":      BundleFormatSigstore,
			"output_certificate": certPath,
		})
		assert.Equal(t, BundleFormatSigstore, data["bundle_format"])
		assert.Contains(t, data["certificate"], "BEGIN CERTIFICATE")
		assert.NotZero(t, data["tlog_index"])

		verified := sign(t, ctx, &Plugin{}, map[string]any{
			"operation":               OpVerifyBlob,
			"path":                    blobPath,
			"bundle":                  bundlePath,
			"bundle_format":           BundleFormatSigstore,
			"trusted_root":            trustedRootPath,
			"certificate_identity":    stack.subject,
			"certificate_oidc_issuer": stack.issuer,
		})
		assert.Equal(t, true, verified["verified"])
	})

	t.Run("legacy bundle", func(t *testing.T) {
		bundlePath := filepath.Join(t.TempDir(), "SHA256SUMS.bundle")
		data := signBlob(t, ctx, p, map[string]any{
			"path":       blobPath,
			"fulcio_url": stack.fulcioSrv.URL,
			"rekor_url":  stack.rekorSrv.URL,
			"bundle":     bundlePath,
		})
		assert.Equal(t, BundleFormatLegacy, data["bundle_format"])

		lsp, err := pkgcosign.FetchLocalSignedPayloadFromPath(bundlePath)
		require.NoError(t, err)
		require.NotNil(t, lsp.Bundle)
		assert.IsType(t, "", lsp.Bundle.Payload.Body)

		rootPEM, err := cryptoutils.MarshalCertificateToPEM(stack.rootCert)
		require.NoError(t, err)
		interPEM, err := cryptoutils.MarshalCertificateToPEM(stack.interCert)
		require.NoError(t, err)
		rekorPubPEM, err := cryptoutils.MarshalPublicKeyToPEM(&stack.rekorKey.PublicKey)
		require.NoError(t, err)
		ctPubPEM, err := cryptoutils.MarshalPublicKeyToPEM(&stack.ctLogKey.PublicKey)
		require.NoError(t, err)

		t.Setenv("SIGSTORE_REKOR_PUBLIC_KEY", writeBlobFile(t, "rekor.pub", string(rekorPubPEM)))
		t.Setenv("SIGSTORE_CT_LOG_PUBLIC_KEY_FILE", writeBlobFile(t, "ctfe.pub", string(ctPubPEM)))

		verified := sign(t, ctx, &Plugin{}, map[string]any{
			"operation":               OpVerifyBlob,
			"path":                    blobPath,
			"bundle":                  bundlePath,
			"ca_roots":                writeBlobFile(t, "roots.pem", string(rootPEM)),
			"ca_intermediates":        writeBlobFile(t, "inters.pem", string(interPEM)),
			"certificate_identity":    stack.subject,
			"certificate_oidc_issuer": stack.issuer,
		})
		assert.Equal(t, true, verified["verified"])
		assert.Equal(t, true, verified["bundle_verified"])
	})
}

func TestSign_Keyless_CustomEnvTrustRoots(t *testing.T) {
	ctx := context.Background()

	// Exercise independent CA/CT-log stacks sequentially so SIGSTORE_ROOT_FILE
	// and SIGSTORE_CT_LOG_PUBLIC_KEY_FILE reload per call and accept response-
	// supplied intermediates when SIGSTORE_ROOT_FILE holds only a root CA or a
	// rotated intermediate CA.
	for i := range 3 {
		stack := newTestSigstoreStack(t, testFulcioBehavior{})
		p := &Plugin{}

		var rootCerts []*x509.Certificate
		switch i {
		case 0:
			rootCerts = []*x509.Certificate{stack.rootCert, stack.interCert}
		case 1:
			rootCerts = []*x509.Certificate{stack.rootCert}
		default:
			rotatedStack := newTestSigstoreStack(t, testFulcioBehavior{})
			rootCerts = []*x509.Certificate{stack.rootCert, rotatedStack.interCert}
		}
		chainBytes, err := cryptoutils.MarshalCertificatesToPEM(rootCerts)
		require.NoError(t, err)
		rootFile := writeBlobFile(t, fmt.Sprintf("fulcio-roots-%d.pem", i), string(chainBytes))

		ctPubPEM, err := cryptoutils.MarshalPublicKeyToPEM(&stack.ctLogKey.PublicKey)
		require.NoError(t, err)
		ctKeyFile := writeBlobFile(t, fmt.Sprintf("ctfe-%d.pub", i), string(ctPubPEM))

		t.Setenv("SIGSTORE_ROOT_FILE", rootFile)
		t.Setenv("SIGSTORE_CT_LOG_PUBLIC_KEY_FILE", ctKeyFile)
		t.Setenv("SIGSTORE_ID_TOKEN", stack.idToken(t))

		data := signBlob(t, ctx, p, map[string]any{
			"content":     "env-root-verified-payload\n",
			"fulcio_url":  stack.fulcioSrv.URL,
			"tlog_upload": false,
		})
		assert.Equal(t, true, data["success"])
		assert.Contains(t, data["certificate"], "BEGIN CERTIFICATE")
	}
}

func TestSign_Keyless_FulcioSecurityChecks(t *testing.T) {
	wrongCTKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	wrongLeafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	tests := []struct {
		name             string
		behavior         testFulcioBehavior
		fulcioURL        string
		skipFulcioVerify bool
		wantErr          string
	}{
		{
			name:     "rejects certificate missing embedded SCT",
			behavior: testFulcioBehavior{omitSCT: true},
			wantErr:  "verifying Fulcio certificate",
		},
		{
			name:     "rejects SCT signed by untrusted CT log",
			behavior: testFulcioBehavior{overrideCTKey: wrongCTKey},
			wantErr:  "verifying Fulcio certificate",
		},
		{
			name:     "rejects certificate chained to untrusted CA",
			behavior: testFulcioBehavior{untrustedCA: true},
			wantErr:  "verifying Fulcio certificate",
		},
		{
			name:     "rejects already-expired Fulcio certificate",
			behavior: testFulcioBehavior{expiredLeaf: true},
			wantErr:  "verifying Fulcio certificate expiry",
		},
		{
			name:     "rejects not-yet-valid Fulcio certificate",
			behavior: testFulcioBehavior{futureLeaf: true},
			wantErr:  "verifying Fulcio certificate expiry",
		},
		{
			name:             "rejects mismatched certificate public key even when skip verify is set",
			behavior:         testFulcioBehavior{overridePubKey: &wrongLeafKey.PublicKey},
			skipFulcioVerify: true,
			wantErr:          "certificate public key does not match ephemeral key",
		},
		{
			name:      "rejects non-http fulcio_url scheme",
			fulcioURL: "ftp://fulcio.example.org",
			wantErr:   "invalid fulcio_url",
		},
		{
			name:             "allows private Fulcio without public SCT when skip verify is explicitly enabled",
			behavior:         testFulcioBehavior{omitSCT: true, untrustedCA: true},
			skipFulcioVerify: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			stack := newTestSigstoreStack(t, tt.behavior)
			p := &Plugin{trustedMaterial: stack.trustedRoot}
			t.Setenv("SIGSTORE_ID_TOKEN", stack.idToken(t))

			fulcioURL := stack.fulcioSrv.URL
			if tt.fulcioURL != "" {
				fulcioURL = tt.fulcioURL
			}

			out, execErr := p.ExecuteProvider(context.Background(), ProviderName, map[string]any{
				"operation":                   OpSignBlob,
				"content":                     "security-check-payload\n",
				"fulcio_url":                  fulcioURL,
				"tlog_upload":                 false,
				"fulcio_insecure_skip_verify": tt.skipFulcioVerify,
			})
			if tt.wantErr != "" {
				require.Error(t, execErr)
				assert.Contains(t, execErr.Error(), tt.wantErr)
				return
			}
			require.NoError(t, execErr)
			require.NotNil(t, out)
		})
	}
}

func TestSignBlob_KeyBased_WithRekorUpload(t *testing.T) {
	stack := newTestSigstoreStack(t, testFulcioBehavior{})
	key := writeTestKey(t)
	p := &Plugin{}
	ctx := context.Background()

	bundlePath := filepath.Join(t.TempDir(), "key-rekor.bundle")
	data := signBlob(t, ctx, p, map[string]any{
		"content":   "key-based-rekor-payload\n",
		"key":       key.path,
		"rekor_url": stack.rekorSrv.URL,
		"bundle":    bundlePath,
	})
	assert.Equal(t, true, data["success"])
	assert.Equal(t, int64(1), data["tlog_index"])

	// Rekor server error surfaces cleanly through uploadToRekor.
	errRekor := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "rekor unavailable", http.StatusServiceUnavailable)
	}))
	t.Cleanup(errRekor.Close)

	_, err := p.ExecuteProvider(ctx, ProviderName, map[string]any{
		"operation": OpSignBlob,
		"content":   "key-based-rekor-payload\n",
		"key":       key.path,
		"rekor_url": errRekor.URL,
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "uploading to transparency log")
}

func TestEphemeralKeypair_Methods(t *testing.T) {
	t.Parallel()

	kp, err := newEphemeralKeypair()
	require.NoError(t, err)
	assert.Equal(t, protocommon.HashAlgorithm_SHA2_256, kp.GetHashAlgorithm())
	assert.Equal(t, protocommon.PublicKeyDetails_PKIX_ECDSA_P256_SHA_256, kp.GetSigningAlgorithm())
	assert.Equal(t, "ECDSA", kp.GetKeyAlgorithm())
	assert.NotEmpty(t, kp.GetHint())
	assert.NotNil(t, kp.GetPublicKey())

	pemStr, err := kp.GetPublicKeyPem()
	require.NoError(t, err)
	assert.Contains(t, pemStr, "BEGIN PUBLIC KEY")

	sig, digest, err := kp.SignData(context.Background(), []byte("ephemeral-test"))
	require.NoError(t, err)
	assert.Len(t, digest, sha256.Size)
	require.NoError(t, kp.sv.VerifySignature(bytes.NewReader(sig), bytes.NewReader([]byte("ephemeral-test"))))
}

func TestRekorBundleFromTLE_EdgeCases(t *testing.T) {
	t.Parallel()

	assert.Nil(t, rekorBundleFromTLE(nil))
	assert.Nil(t, rekorBundleFromTLE(&protorekor.TransparencyLogEntry{LogIndex: 5}))

	tle := &protorekor.TransparencyLogEntry{
		LogIndex:          42,
		IntegratedTime:    1700000000,
		LogId:             &protocommon.LogId{KeyId: []byte{0xde, 0xad, 0xbe, 0xef}},
		CanonicalizedBody: []byte(`{"kind":"hashedrekord"}`),
		InclusionPromise: &protorekor.InclusionPromise{
			SignedEntryTimestamp: []byte("set-bytes"),
		},
	}
	rb := rekorBundleFromTLE(tle)
	require.NotNil(t, rb)
	assert.Equal(t, []byte("set-bytes"), rb.SignedEntryTimestamp)
	assert.Equal(t, int64(42), rb.Payload.LogIndex)
	assert.Equal(t, int64(1700000000), rb.Payload.IntegratedTime)
	assert.Equal(t, "deadbeef", rb.Payload.LogID)
	assert.Equal(t, base64.StdEncoding.EncodeToString([]byte(`{"kind":"hashedrekord"}`)), rb.Payload.Body)
}

func TestSign_Keyless_SkipVerifyPreservesFulcioChain(t *testing.T) {
	stack := newTestSigstoreStack(t, testFulcioBehavior{omitSCT: true})
	srv, regPlugin := setupRegistry(t)
	// Leave trustedMaterial unset on regPlugin to mirror a private Fulcio
	// deployment where client-side Fulcio verification is skipped.
	regPlugin.trustedMaterial = nil

	ctx := context.Background()
	t.Setenv("SIGSTORE_ID_TOKEN", stack.idToken(t))

	s, err := regPlugin.buildSigner(ctx, &signIdentity{
		keyless:          true,
		fulcioURL:        stack.fulcioSrv.URL,
		skipFulcioVerify: true,
	})
	require.NoError(t, err)
	t.Cleanup(s.Close)

	require.NotEmpty(t, s.chain, "chainPEM must be populated when fulcio_insecure_skip_verify is true")
	chainCerts, err := cryptoutils.UnmarshalCertificatesFromPEM(s.chain)
	require.NoError(t, err)
	require.Len(t, chainCerts, 2)
	assert.True(t, chainCerts[0].Equal(stack.interCert), "first chain certificate must be the Fulcio intermediate")
	assert.True(t, chainCerts[1].Equal(stack.rootCert), "second chain certificate must be the Fulcio root")

	digest := pushRandomImage(t, srv, "myorg/private-fulcio:v1")
	data := sign(t, ctx, regPlugin, map[string]any{
		"operation":                   OpSign,
		"ref":                         registryRef(srv, "myorg/private-fulcio:v1"),
		"fulcio_url":                  stack.fulcioSrv.URL,
		"tlog_upload":                 false,
		"fulcio_insecure_skip_verify": true,
	})
	assert.Equal(t, true, data["success"])

	// Verify the published OCI signature using ONLY the private root CA (no
	// intermediates pre-loaded), proving cosign's verifier reconstructs the
	// intermediate pool from the attached signature chain.
	privateRoots := x509.NewCertPool()
	privateRoots.AddCert(stack.rootCert)
	digestRef := mustParseDigestRef(t, srv, "myorg/private-fulcio", digest)
	co := &pkgcosign.CheckOpts{
		RootCerts:         privateRoots,
		IgnoreSCT:         true,
		IgnoreTlog:        true,
		ClaimVerifier:     pkgcosign.SimpleClaimVerifier,
		ExperimentalOCI11: true,
		Identities: []pkgcosign.Identity{{
			Issuer:  stack.issuer,
			Subject: stack.subject,
		}},
		RegistryClientOpts: []ociremote.Option{
			ociremote.WithRemoteOptions(ggcRemote.WithContext(ctx)),
		},
	}
	sigs, _, err := pkgcosign.VerifyImageSignatures(ctx, digestRef, co)
	require.NoError(t, err)
	require.Len(t, sigs, 1)
}

func TestParseFulcioChainCerts(t *testing.T) {
	t.Parallel()

	stack := newTestSigstoreStack(t, testFulcioBehavior{omitSCT: true})
	rootPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: stack.rootCert.Raw}))
	interPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: stack.interCert.Raw}))

	// Issue a distinct leaf cert signed by interCert for unit parsing.
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(777),
		Subject:      pkix.Name{CommonName: "leaf"},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, stack.interCert, &leafKey.PublicKey, stack.interKey)
	require.NoError(t, err)
	leafPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}))

	tests := []struct {
		name      string
		body      string
		wantCount int
		wantErr   string
	}{
		{
			name:      "empty body returns nil",
			body:      "",
			wantCount: 0,
		},
		{
			name:      "embedded sct chain preserves intermediate and root",
			body:      fmt.Sprintf(`{"signedCertificateEmbeddedSct":{"chain":{"certificates":[%q,%q,%q]}}}`, leafPEM, interPEM, rootPEM),
			wantCount: 2,
		},
		{
			name:      "detached sct chain preserves intermediate and root",
			body:      fmt.Sprintf(`{"signedCertificateDetachedSct":{"chain":{"certificates":[%q,%q,%q]}}}`, leafPEM, interPEM, rootPEM),
			wantCount: 2,
		},
		{
			name:      "concatenated pem blocks in single element preserves chain",
			body:      fmt.Sprintf(`{"signedCertificateEmbeddedSct":{"chain":{"certificates":[%q]}}}`, leafPEM+"\n"+interPEM+"\n"+rootPEM),
			wantCount: 2,
		},
		{
			name:      "leaf only returns nil chain",
			body:      fmt.Sprintf(`{"signedCertificateEmbeddedSct":{"chain":{"certificates":[%q]}}}`, leafPEM),
			wantCount: 0,
		},
		{
			name:    "invalid json returns error",
			body:    `{not-json`,
			wantErr: "decoding Fulcio response",
		},
		{
			name:    "non-pem trailing chain entry returns error",
			body:    fmt.Sprintf(`{"signedCertificateEmbeddedSct":{"chain":{"certificates":[%q,"not-a-pem"]}}}`, leafPEM),
			wantErr: "decoding Fulcio certificate chain PEM",
		},
		{
			name: "unexpected pem block type returns error",
			body: fmt.Sprintf(`{"signedCertificateEmbeddedSct":{"chain":{"certificates":[%q,%q]}}}`,
				leafPEM, string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: []byte("abc")}))),
			wantErr: "unexpected PEM block type",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, perr := parseFulcioChainCerts([]byte(tt.body))
			if tt.wantErr != "" {
				require.Error(t, perr)
				assert.Contains(t, perr.Error(), tt.wantErr)
				return
			}
			require.NoError(t, perr)
			assert.Len(t, got, tt.wantCount)
		})
	}
}
