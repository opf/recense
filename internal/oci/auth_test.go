package oci

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/go-containerregistry/pkg/name"
)

func TestDockerConfigAuth(t *testing.T) {
	target, err := name.NewRepository("registry.example.com/example")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	token := base64.StdEncoding.EncodeToString([]byte("fixture-user:fixture-password"))
	config := []byte(fmt.Sprintf(`{"auths":{"https://registry.example.com":{"auth":%q}}}`, token))
	if err := os.WriteFile(filepath.Join(dir, "config.json"), config, 0o600); err != nil {
		t.Fatal(err)
	}
	auth, err := registryAuth(t.Context(), target, dir)
	if err != nil {
		t.Fatal(err)
	}
	creds, err := auth.Authorization()
	if err != nil || creds.Username != "fixture-user" || creds.Password != "fixture-password" {
		t.Fatal("configured registry credentials did not resolve")
	}
}

func TestECRSignature(t *testing.T) {
	req, err := http.NewRequest(http.MethodPost, "https://api.ecr.us-east-1.amazonaws.com/", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-amz-json-1.1")
	req.Header.Set("X-Amz-Target", "AmazonEC2ContainerRegistry_V20150921.GetAuthorizationToken")
	signECR(req, "{}", "us-east-1", awsCredentials{"example-key", "example-secret", "session-token", time.Time{}},
		time.Date(2026, 2, 1, 3, 4, 5, 0, time.UTC))
	const expected = "AWS4-HMAC-SHA256 Credential=example-key/20260201/us-east-1/ecr/aws4_request, " +
		"SignedHeaders=content-type;host;x-amz-date;x-amz-security-token;x-amz-target, " +
		"Signature=344f2933c47e2304c181cd47a063631dc930e4063bf6373c5c67c5b30b790992"
	if req.Header.Get("Authorization") != expected || req.Header.Get("X-Amz-Security-Token") != "session-token" {
		t.Fatal("ECR request does not match the SigV4 fixture")
	}
}

func TestECRCredentialSources(t *testing.T) {
	const credentialJSON = `{"AccessKeyId":"fixture-key","SecretAccessKey":"fixture-secret","Token":"fixture-session"}`
	for _, provider := range []string{"environment", "pod identity", "web identity", "IMDSv2"} {
		t.Run(provider, func(t *testing.T) {
			for _, name := range []string{
				"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN",
				"AWS_CONTAINER_CREDENTIALS_FULL_URI", "AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE",
				"AWS_WEB_IDENTITY_TOKEN_FILE", "AWS_ROLE_ARN", "AWS_ROLE_SESSION_NAME", "AWS_EC2_METADATA_DISABLED",
			} {
				t.Setenv(name, "")
			}
			tokenFile := filepath.Join(t.TempDir(), "token")
			if err := os.WriteFile(tokenFile, []byte("fixture-token\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			switch provider {
			case "environment":
				t.Setenv("AWS_ACCESS_KEY_ID", "fixture-key")
				t.Setenv("AWS_SECRET_ACCESS_KEY", "fixture-secret")
				t.Setenv("AWS_SESSION_TOKEN", "fixture-session")
			case "pod identity":
				t.Setenv("AWS_CONTAINER_CREDENTIALS_FULL_URI", "http://169.254.170.23/v1/credentials")
				t.Setenv("AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE", tokenFile)
			case "web identity":
				t.Setenv("AWS_WEB_IDENTITY_TOKEN_FILE", tokenFile)
				t.Setenv("AWS_ROLE_ARN", "arn:aws:iam::123456789012:role/fixture")
			}
			requests := 0
			client := &http.Client{Transport: authTransport(func(req *http.Request) (*http.Response, error) {
				requests++
				switch req.URL.Host {
				case "169.254.170.23":
					if provider != "pod identity" || req.Header.Get("Authorization") != "fixture-token" || req.URL.Path != "/v1/credentials" {
						t.Error("unexpected Pod Identity request")
					}
					return authResponse(credentialJSON), nil
				case "sts.us-east-1.amazonaws.com":
					if provider != "web identity" || req.Method != http.MethodPost || req.ParseForm() != nil ||
						req.Form.Get("Action") != "AssumeRoleWithWebIdentity" || req.Form.Get("WebIdentityToken") != "fixture-token" ||
						req.Form.Get("RoleArn") != "arn:aws:iam::123456789012:role/fixture" {
						t.Error("unexpected web identity request")
					}
					return authResponse(`<AssumeRoleWithWebIdentityResponse><AssumeRoleWithWebIdentityResult><Credentials>
						<AccessKeyId>fixture-key</AccessKeyId><SecretAccessKey>fixture-secret</SecretAccessKey>
						<SessionToken>fixture-session</SessionToken></Credentials></AssumeRoleWithWebIdentityResult></AssumeRoleWithWebIdentityResponse>`), nil
				case "169.254.169.254":
					if provider != "IMDSv2" {
						t.Error("unexpected IMDSv2 request")
					}
					if req.URL.Path == "/latest/api/token" {
						if req.Method != http.MethodPut || req.Header.Get("X-aws-ec2-metadata-token-ttl-seconds") == "" {
							t.Error("expected an IMDSv2 token request")
						}
						return authResponse("imds-token"), nil
					}
					if req.Header.Get("X-aws-ec2-metadata-token") != "imds-token" {
						t.Error("IMDSv2 credential request is missing its token")
					}
					if req.URL.Path == "/latest/meta-data/iam/security-credentials/" {
						return authResponse("fixture-role"), nil
					}
					if req.URL.Path == "/latest/meta-data/iam/security-credentials/fixture-role" {
						return authResponse(credentialJSON), nil
					}
					return nil, fmt.Errorf("unexpected IMDSv2 path %q", req.URL.Path)
				case "api.ecr.us-east-1.amazonaws.com":
					if req.Method != http.MethodPost || req.Header.Get("X-Amz-Target") != "AmazonEC2ContainerRegistry_V20150921.GetAuthorizationToken" ||
						!strings.Contains(req.Header.Get("Authorization"), "Credential=fixture-key/") ||
						req.Header.Get("X-Amz-Security-Token") != "fixture-session" {
						t.Error("expected a signed ECR GetAuthorizationToken request")
					}
					token, _ := json.Marshal(base64.StdEncoding.EncodeToString([]byte("AWS:fixture-password")))
					return authResponse(`{"authorizationData":[{"authorizationToken":` + string(token) + `}]}`), nil
				default:
					return nil, fmt.Errorf("unexpected mock AWS endpoint %q", req.URL.Host)
				}
			})}
			auth, err := (awsClient{service: client, metadata: client}).ecrAuth(t.Context(), "us-east-1")
			if err != nil {
				t.Fatal(err)
			}
			creds, err := auth.Authorization()
			if err != nil || creds.Username != "AWS" || creds.Password != "fixture-password" {
				t.Fatal("incorrect ECR registry authentication")
			}
			want := map[string]int{"environment": 1, "pod identity": 2, "web identity": 2, "IMDSv2": 4}
			if requests != want[provider] {
				t.Fatalf("made %d requests, want %d", requests, want[provider])
			}
		})
	}
}

type authTransport func(*http.Request) (*http.Response, error)

func (f authTransport) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func authResponse(body string) *http.Response {
	return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body))}
}
