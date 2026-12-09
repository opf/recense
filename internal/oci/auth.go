package oci

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
)

func registryAuth(ctx context.Context, target authn.Resource, configDir string) (authn.Authenticator, error) {
	if configDir != "" {
		auth, err := dockerConfigAuth(configDir, target)
		if err != nil || auth != nil {
			return auth, err
		}
	}
	var ecrErr error
	if match := ecrHost.FindStringSubmatch(target.RegistryStr()); match != nil {
		var auth authn.Authenticator
		auth, ecrErr = newAWSClient().ecrAuth(ctx, match[1])
		if ecrErr == nil {
			return auth, nil
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	auth, err := authn.Resolve(ctx, authn.DefaultKeychain, target)
	if err == nil && auth != authn.Anonymous {
		return auth, nil
	}
	if err != nil {
		err = errors.New("default registry credential lookup failed")
	}
	return authn.Anonymous, errors.Join(ecrErr, err)
}

func dockerConfigAuth(dir string, target authn.Resource) (authn.Authenticator, error) {
	file, err := os.Open(filepath.Join(dir, "config.json"))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, maxMetadataBytes+1))
	if err != nil || len(data) > maxMetadataBytes {
		return nil, errors.New("cannot read Docker config.json within size limit")
	}
	var config struct {
		Auths map[string]json.RawMessage `json:"auths"`
	}
	if err := json.Unmarshal(data, &config); err != nil {
		return nil, errors.New("invalid Docker config.json")
	}

	host := target.RegistryStr()
	keys := []string{target.String(), host, "https://" + host, "https://" + host + "/v1/", "http://" + host}
	if host == name.DefaultRegistry {
		keys = append(keys, authn.DefaultAuthKey, "docker.io")
	}
	for _, key := range keys {
		value, found := config.Auths[key]
		if !found {
			continue
		}
		var auth authn.AuthConfig
		if err := json.Unmarshal(value, &auth); err != nil {
			return nil, errors.New("invalid registry authentication in Docker config.json")
		}
		if auth != (authn.AuthConfig{}) {
			return authn.FromConfig(auth), nil
		}
	}
	return nil, nil
}
