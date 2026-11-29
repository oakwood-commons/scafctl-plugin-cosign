package cosign

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	sdkplugin "github.com/oakwood-commons/scafctl-plugin-sdk/plugin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestStaticKeychain_Resolve(t *testing.T) {
	kc := newStaticKeychain("ghcr.io", "user", "pass")

	t.Run("matching registry", func(t *testing.T) {
		reg, err := name.NewRegistry("ghcr.io")
		require.NoError(t, err)
		auth, err := kc.Resolve(reg)
		require.NoError(t, err)
		assert.NotEqual(t, authn.Anonymous, auth)
	})

	t.Run("non-matching registry", func(t *testing.T) {
		reg, err := name.NewRegistry("ecr.io")
		require.NoError(t, err)
		auth, err := kc.Resolve(reg)
		require.NoError(t, err)
		assert.Equal(t, authn.Anonymous, auth)
	})
}

func TestStaticKeychain_EmptyRegistry(t *testing.T) {
	kc := &staticKeychain{registry: "", auth: &authn.Basic{Username: "x", Password: "y"}}
	reg, err := name.NewRegistry("anything.io")
	require.NoError(t, err)
	auth, err := kc.Resolve(reg)
	require.NoError(t, err)
	assert.Equal(t, authn.Anonymous, auth)
}

func TestBuildKeychain_WithCredentials(t *testing.T) {
	kc := buildKeychain(context.Background(), "mycli", "ghcr.io", "user", "token", "", "")
	assert.NotNil(t, kc)
}

func TestBuildKeychain_WithoutCredentials(t *testing.T) {
	kc := buildKeychain(context.Background(), "", "", "", "", "", "")
	assert.NotNil(t, kc)
}

func TestScafctlKeychain_Resolve(t *testing.T) {
	// Create a temp directory simulating scafctl config.
	tmpDir := t.TempDir()

	// Write a container auth file.
	authFile := filepath.Join(tmpDir, "auth.json")
	creds := base64.StdEncoding.EncodeToString([]byte("testuser:testtoken"))
	dc := dockerConfig{
		Auths: map[string]dockerAuth{
			"ghcr.io": {Auth: creds},
		},
	}
	data, err := json.Marshal(dc)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(authFile, data, 0o600))

	// Write registries.json pointing to it.
	regFile := filepath.Join(tmpDir, "registries.json")
	rc := registriesConfig{
		Registries: map[string]registryEntry{
			"ghcr.io": {
				Username:          "testuser",
				ContainerAuthFile: authFile,
			},
		},
	}
	data, err = json.Marshal(rc)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(regFile, data, 0o600))

	// Override config path via XDG_CONFIG_HOME.
	t.Setenv("XDG_CONFIG_HOME", tmpDir)

	// Isolate from any real host credentials (e.g. ~/.config/containers/auth.json
	// or $XDG_RUNTIME_DIR/containers/auth.json) so "unknown registry" cases can't
	// pick up creds that happen to exist on the machine running the test.
	t.Setenv("HOME", tmpDir)
	t.Setenv("USERPROFILE", tmpDir)
	t.Setenv("XDG_RUNTIME_DIR", "")

	// Rename "scafctl" subdir structure — configPath("scafctl", ...) expects <xdg>/scafctl/registries.json.
	scafctlDir := filepath.Join(tmpDir, "scafctl")
	require.NoError(t, os.MkdirAll(scafctlDir, 0o750))
	require.NoError(t, os.Rename(regFile, filepath.Join(scafctlDir, "registries.json")))

	kc := &scafctlKeychain{}

	t.Run("known registry returns credentials", func(t *testing.T) {
		reg, err := name.NewRegistry("ghcr.io")
		require.NoError(t, err)
		auth, err := kc.Resolve(reg)
		require.NoError(t, err)
		assert.NotEqual(t, authn.Anonymous, auth)

		// Verify it's the right creds.
		authCfg, err := auth.Authorization()
		require.NoError(t, err)
		assert.Equal(t, "testuser", authCfg.Username)
		assert.Equal(t, "testtoken", authCfg.Password)
	})

	t.Run("unknown registry returns anonymous", func(t *testing.T) {
		reg, err := name.NewRegistry("registry.redhat.io")
		require.NoError(t, err)
		auth, err := kc.Resolve(reg)
		require.NoError(t, err)
		assert.Equal(t, authn.Anonymous, auth)
	})
}

func TestScafctlKeychain_NoConfig(t *testing.T) {
	// Point to a non-existent config dir and home to prevent finding
	// real container auth files on the test machine.
	t.Setenv("XDG_CONFIG_HOME", "/nonexistent/path")
	t.Setenv("USERPROFILE", "/nonexistent/home")
	t.Setenv("HOME", "/nonexistent/home")
	t.Setenv("XDG_RUNTIME_DIR", "")

	kc := &scafctlKeychain{}
	reg, err := name.NewRegistry("ghcr.io")
	require.NoError(t, err)
	auth, err := kc.Resolve(reg)
	require.NoError(t, err)
	assert.Equal(t, authn.Anonymous, auth)
}

func TestDetectAuthHandler(t *testing.T) {
	tests := []struct {
		registry string
		handler  string
		known    bool
	}{
		{"ghcr.io", "github", true},
		{"gcr.io", "gcp", true},
		{"us-docker.pkg.dev", "gcp", true},
		{"myacr.azurecr.io", "entra", true},
		{"registry.redhat.io", "", false},
		{"quay.io", "", false},
		{"docker.io", "", true},
		{"index.docker.io", "", true},
		{"registry-1.docker.io", "", true},
	}
	for _, tt := range tests {
		t.Run(tt.registry, func(t *testing.T) {
			handler, known := detectAuthHandler(tt.registry)
			assert.Equal(t, tt.handler, handler)
			assert.Equal(t, tt.known, known)
		})
	}
}

func TestReadContainerAuth_InvalidBase64(t *testing.T) {
	tmpFile := filepath.Join(t.TempDir(), "auth.json")
	dc := dockerConfig{
		Auths: map[string]dockerAuth{
			"ghcr.io": {Auth: "not-valid-base64!!!"},
		},
	}
	data, err := json.Marshal(dc)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(tmpFile, data, 0o600))

	auth, err := readContainerAuth(tmpFile, "ghcr.io")
	assert.Error(t, err)
	assert.Nil(t, auth)
}

func TestHostKeychain_NoHostClient(t *testing.T) {
	// When no host client is in context, hostKeychain should return anonymous.
	kc := &hostKeychain{
		ctx:     context.Background(),
		handler: "github",
		scope:   "read:packages",
	}
	reg, err := name.NewRegistry("ghcr.io")
	require.NoError(t, err)
	auth, err := kc.Resolve(reg)
	require.NoError(t, err)
	assert.Equal(t, authn.Anonymous, auth)
}

func TestHostKeychain_AutoDetectHandler(t *testing.T) {
	// When handler is empty, it should detect from registry and still return anonymous (no host client).
	kc := &hostKeychain{
		ctx: context.Background(),
	}
	reg, err := name.NewRegistry("ghcr.io")
	require.NoError(t, err)
	auth, err := kc.Resolve(reg)
	require.NoError(t, err)
	assert.Equal(t, authn.Anonymous, auth)
}

func TestDefaultScopeForHandler(t *testing.T) {
	assert.Equal(t, "read:packages,write:packages", defaultScopeForHandler("github"))
	assert.Equal(t, "https://www.googleapis.com/auth/cloud-platform", defaultScopeForHandler("gcp"))
	assert.Empty(t, defaultScopeForHandler("unknown"))
}

func TestConfigPath_XDGOverride(t *testing.T) {
	// When XDG_CONFIG_HOME is set, it takes priority over HOME.
	t.Setenv("XDG_CONFIG_HOME", "/custom/config")
	path := configPath("scafctl", "registries.json")
	assert.Equal(t, filepath.Join("/custom/config", "scafctl", "registries.json"), path)

	// Unsafe appName is sanitized to scafctl under the base root.
	assert.Equal(t, filepath.Join("/custom/config", "scafctl", "registries.json"), configPath("../evil", "registries.json"))

	// Escaping base via filename is rejected by the prefix guard.
	assert.Empty(t, configPath("mycli", "../../etc/passwd"))
}

func TestSanitizeBinaryName_AndCandidates(t *testing.T) {
	tests := []struct {
		input string
		want  string
		apps  []string
	}{
		{input: "", want: "scafctl", apps: []string{"scafctl"}},
		{input: "   ", want: "scafctl", apps: []string{"scafctl"}},
		{input: "scafctl", want: "scafctl", apps: []string{"scafctl"}},
		{input: "mycli", want: "mycli", apps: []string{"mycli", "scafctl"}},
		{input: "  my_cli-2.0  ", want: "my_cli-2.0", apps: []string{"my_cli-2.0", "scafctl"}},
		{input: "../evil", want: "scafctl", apps: []string{"scafctl"}},
		{input: "a/b", want: "scafctl", apps: []string{"scafctl"}},
		{input: `a\b`, want: "scafctl", apps: []string{"scafctl"}},
		{input: "..", want: "scafctl", apps: []string{"scafctl"}},
		{input: "foo..bar", want: "scafctl", apps: []string{"scafctl"}},
		{input: ".hidden", want: "scafctl", apps: []string{"scafctl"}},
		{input: "-flag", want: "scafctl", apps: []string{"scafctl"}},
		{input: "bad$char", want: "scafctl", apps: []string{"scafctl"}},
		{input: strings.Repeat("x", 64), want: strings.Repeat("x", 64), apps: []string{strings.Repeat("x", 64), "scafctl"}},
		{input: strings.Repeat("x", 65), want: "scafctl", apps: []string{"scafctl"}},
	}

	for _, tt := range tests {
		assert.Equal(t, tt.want, sanitizeBinaryName(tt.input), "sanitizeBinaryName(%q)", tt.input)
		assert.Equal(t, tt.apps, candidateConfigApps(tt.input), "candidateConfigApps(%q)", tt.input)
	}
}

func TestScafctlKeychain_EmbedderBinaryName(t *testing.T) {
	writeAuthFixture := func(t *testing.T, configHome, app string, credsByRegistry map[string][2]string) {
		t.Helper()
		appDir := filepath.Join(configHome, app)
		require.NoError(t, os.MkdirAll(appDir, 0o750))

		authFile := filepath.Join(appDir, "auth.json")
		auths := make(map[string]dockerAuth, len(credsByRegistry))
		entries := make(map[string]registryEntry, len(credsByRegistry))
		for reg, pair := range credsByRegistry {
			creds := base64.StdEncoding.EncodeToString([]byte(pair[0] + ":" + pair[1]))
			auths[reg] = dockerAuth{Auth: creds}
			entries[reg] = registryEntry{Username: pair[0], ContainerAuthFile: authFile}
		}

		dcData, err := json.Marshal(dockerConfig{Auths: auths})
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(authFile, dcData, 0o600))

		rcData, err := json.Marshal(registriesConfig{Registries: entries})
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(filepath.Join(appDir, "registries.json"), rcData, 0o600))
	}

	t.Run("prefers embedder registries.json and falls back per-registry to scafctl", func(t *testing.T) {
		tmpDir := t.TempDir()
		t.Setenv("XDG_CONFIG_HOME", tmpDir)
		t.Setenv("HOME", tmpDir)
		t.Setenv("USERPROFILE", tmpDir)
		t.Setenv("XDG_RUNTIME_DIR", "")

		writeAuthFixture(t, tmpDir, "mycli", map[string][2]string{
			"ghcr.io": {"mycli-user", "mycli-token"},
		})
		writeAuthFixture(t, tmpDir, "scafctl", map[string][2]string{
			"ghcr.io":            {"scafctl-user", "scafctl-token"},
			"harbor.example.com": {"shared-user", "shared-token"},
		})

		p := &Plugin{}
		require.NoError(t, p.ConfigureProvider(context.Background(), ProviderName, sdkplugin.ProviderConfig{
			BinaryName: "mycli",
		}))
		kc := p.getKeychain(context.Background())

		reg, err := name.NewRegistry("ghcr.io")
		require.NoError(t, err)
		auth, err := kc.Resolve(reg)
		require.NoError(t, err)
		authCfg, err := auth.Authorization()
		require.NoError(t, err)
		assert.Equal(t, "mycli-user", authCfg.Username)
		assert.Equal(t, "mycli-token", authCfg.Password)

		fallbackReg, err := name.NewRegistry("harbor.example.com")
		require.NoError(t, err)
		fallbackAuth, err := kc.Resolve(fallbackReg)
		require.NoError(t, err)
		fallbackCfg, err := fallbackAuth.Authorization()
		require.NoError(t, err)
		assert.Equal(t, "shared-user", fallbackCfg.Username)
		assert.Equal(t, "shared-token", fallbackCfg.Password)

		cfg, err := loadRegistriesConfig("mycli")
		require.NoError(t, err)
		assert.Equal(t, "mycli-user", cfg.Registries["ghcr.io"].Username)
		assert.Equal(t, "shared-user", cfg.Registries["harbor.example.com"].Username)
	})

	t.Run("falls back to scafctl registries.json when embedder config is absent", func(t *testing.T) {
		tmpDir := t.TempDir()
		t.Setenv("XDG_CONFIG_HOME", tmpDir)
		t.Setenv("HOME", tmpDir)
		t.Setenv("USERPROFILE", tmpDir)
		t.Setenv("XDG_RUNTIME_DIR", "")

		writeAuthFixture(t, tmpDir, "scafctl", map[string][2]string{
			"ghcr.io": {"scafctl-user", "scafctl-token"},
		})

		kc := &scafctlKeychain{binaryName: "mycli"}
		reg, err := name.NewRegistry("ghcr.io")
		require.NoError(t, err)
		auth, err := kc.Resolve(reg)
		require.NoError(t, err)
		authCfg, err := auth.Authorization()
		require.NoError(t, err)
		assert.Equal(t, "scafctl-user", authCfg.Username)
		assert.Equal(t, "scafctl-token", authCfg.Password)

		cfg, err := loadRegistriesConfig("mycli")
		require.NoError(t, err)
		assert.Equal(t, "scafctl-user", cfg.Registries["ghcr.io"].Username)
	})
}

func TestLookupRegistryHandler(t *testing.T) {
	// Create a temp dir with a config.yaml containing customOAuth2 entries.
	tmpDir := t.TempDir()
	scafctlDir := filepath.Join(tmpDir, "scafctl")
	require.NoError(t, os.MkdirAll(scafctlDir, 0o750))

	configYAML := `auth:
  customOAuth2:
    - name: acme-quay
      registry: registry.acme.com
      registryUsername: $oauthtoken
    - name: corp-harbor
      registry: harbor.example.com
      registryUsername: robot$ci
`
	require.NoError(t, os.WriteFile(filepath.Join(scafctlDir, "config.yaml"), []byte(configYAML), 0o600))

	// Point configPath to our temp dir.
	t.Setenv("XDG_CONFIG_HOME", tmpDir)

	t.Run("known enterprise registry", func(t *testing.T) {
		mapping := lookupRegistryHandler("scafctl", "registry.acme.com")
		require.NotNil(t, mapping)
		assert.Equal(t, "acme-quay", mapping.Handler)
		assert.Equal(t, "$oauthtoken", mapping.Username)
	})

	t.Run("second custom registry", func(t *testing.T) {
		mapping := lookupRegistryHandler("scafctl", "harbor.example.com")
		require.NotNil(t, mapping)
		assert.Equal(t, "corp-harbor", mapping.Handler)
		assert.Equal(t, "robot$ci", mapping.Username)
	})

	t.Run("unknown registry returns nil", func(t *testing.T) {
		mapping := lookupRegistryHandler("scafctl", "unknown.example.com")
		assert.Nil(t, mapping)
	})

	t.Run("well-known registry not in customOAuth2 returns nil", func(t *testing.T) {
		mapping := lookupRegistryHandler("scafctl", "ghcr.io")
		assert.Nil(t, mapping)
	})
}

func TestLookupRegistryHandler_EmbedderBinaryName(t *testing.T) {
	t.Run("prefers embedder config.yaml and falls back per-registry to scafctl", func(t *testing.T) {
		tmpDir := t.TempDir()
		t.Setenv("XDG_CONFIG_HOME", tmpDir)

		mycliDir := filepath.Join(tmpDir, "mycli")
		require.NoError(t, os.MkdirAll(mycliDir, 0o750))
		mycliYAML := `auth:
  customOAuth2:
    - name: mycli-quay
      registry: registry.acme.com
      registryUsername: mycli-bot
`
		require.NoError(t, os.WriteFile(filepath.Join(mycliDir, "config.yaml"), []byte(mycliYAML), 0o600))

		scafctlDir := filepath.Join(tmpDir, "scafctl")
		require.NoError(t, os.MkdirAll(scafctlDir, 0o750))
		scafctlYAML := `auth:
  customOAuth2:
    - name: scafctl-quay
      registry: registry.acme.com
      registryUsername: scafctl-bot
    - name: shared-harbor
      registry: harbor.example.com
      registryUsername: robot$ci
`
		require.NoError(t, os.WriteFile(filepath.Join(scafctlDir, "config.yaml"), []byte(scafctlYAML), 0o600))

		mapping := lookupRegistryHandler("mycli", "registry.acme.com")
		require.NotNil(t, mapping)
		assert.Equal(t, "mycli-quay", mapping.Handler)
		assert.Equal(t, "mycli-bot", mapping.Username)

		fallbackMapping := lookupRegistryHandler("mycli", "harbor.example.com")
		require.NotNil(t, fallbackMapping)
		assert.Equal(t, "shared-harbor", fallbackMapping.Handler)
		assert.Equal(t, "robot$ci", fallbackMapping.Username)
	})

	t.Run("falls back to scafctl config.yaml when embedder config is absent", func(t *testing.T) {
		tmpDir := t.TempDir()
		t.Setenv("XDG_CONFIG_HOME", tmpDir)

		scafctlDir := filepath.Join(tmpDir, "scafctl")
		require.NoError(t, os.MkdirAll(scafctlDir, 0o750))
		scafctlYAML := `auth:
  customOAuth2:
    - name: acme-quay
      registry: registry.acme.com
      registryUsername: $oauthtoken
`
		require.NoError(t, os.WriteFile(filepath.Join(scafctlDir, "config.yaml"), []byte(scafctlYAML), 0o600))

		mapping := lookupRegistryHandler("mycli", "registry.acme.com")
		require.NotNil(t, mapping)
		assert.Equal(t, "acme-quay", mapping.Handler)
		assert.Equal(t, "$oauthtoken", mapping.Username)
	})
}

func TestLookupRegistryHandler_NoConfig(t *testing.T) {
	// Point to an empty temp dir — no config.yaml exists.
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	mapping := lookupRegistryHandler("mycli", "registry.acme.com")
	assert.Nil(t, mapping)
}

func TestLookupRegistryHandler_MalformedYAML(t *testing.T) {
	tmpDir := t.TempDir()
	scafctlDir := filepath.Join(tmpDir, "scafctl")
	require.NoError(t, os.MkdirAll(scafctlDir, 0o750))
	require.NoError(t, os.WriteFile(filepath.Join(scafctlDir, "config.yaml"), []byte("not: [valid: yaml:"), 0o600))

	t.Setenv("XDG_CONFIG_HOME", tmpDir)
	mapping := lookupRegistryHandler("scafctl", "registry.acme.com")
	assert.Nil(t, mapping)
}

func TestLoadRegistriesConfig_InvalidOrEmpty(t *testing.T) {
	tests := []struct {
		name    string
		content string
	}{
		{name: "malformed json", content: "{not-valid-json"},
		{name: "empty registries", content: `{"registries":{}}`},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tmpDir := t.TempDir()
			scafctlDir := filepath.Join(tmpDir, "scafctl")
			require.NoError(t, os.MkdirAll(scafctlDir, 0o750))
			require.NoError(t, os.WriteFile(filepath.Join(scafctlDir, "registries.json"), []byte(tt.content), 0o600))

			t.Setenv("XDG_CONFIG_HOME", tmpDir)
			cfg, err := loadRegistriesConfig("scafctl")
			require.Error(t, err)
			assert.Nil(t, cfg)
		})
	}
}
