package oci

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/google/go-containerregistry/pkg/authn"
)

const maxAWSResponseBytes = 1 << 20

var (
	ecrHost = regexp.MustCompile(`^[0-9]{12}\.dkr\.ecr\.([a-z0-9]+(?:-[a-z0-9]+)+-[0-9]+)\.amazonaws\.com$`)
	iamRole = regexp.MustCompile(`^[A-Za-z0-9+=,.@_-]+$`)
)

type awsCredentials struct {
	AccessKeyID     string `xml:"AccessKeyId"`
	SecretAccessKey string
	Token           string `xml:"SessionToken"`
	Expiration      time.Time
}

type awsClient struct {
	service  *http.Client
	metadata *http.Client
}

func newAWSClient() awsClient {
	noRedirect := func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }
	return awsClient{
		service:  &http.Client{Timeout: 5 * time.Second, CheckRedirect: noRedirect},
		metadata: &http.Client{Transport: &http.Transport{}, Timeout: 2 * time.Second, CheckRedirect: noRedirect},
	}
}

func (a awsClient) ecrAuth(ctx context.Context, region string) (authn.Authenticator, error) {
	credentials, err := a.credentials(ctx, region)
	if err != nil {
		return nil, fmt.Errorf("resolve AWS credentials for ECR: %w", err)
	}
	now := time.Now().UTC()
	if credentials.AccessKeyID == "" || credentials.SecretAccessKey == "" ||
		(!credentials.Expiration.IsZero() && !credentials.Expiration.After(now)) {
		return nil, errors.New("incomplete or expired AWS credentials")
	}

	payload := "{}"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://api.ecr."+region+".amazonaws.com/", strings.NewReader(payload))
	if err != nil {
		return nil, errors.New("create ECR token request")
	}
	req.Header.Set("Content-Type", "application/x-amz-json-1.1")
	req.Header.Set("X-Amz-Target", "AmazonEC2ContainerRegistry_V20150921.GetAuthorizationToken")
	signECR(req, payload, region, credentials, now)

	data, err := awsRequest(a.service, req, "ECR authorization token")
	if err != nil {
		return nil, err
	}
	var response struct {
		AuthorizationData []struct {
			AuthorizationToken string `json:"authorizationToken"`
		} `json:"authorizationData"`
	}
	if err := json.Unmarshal(data, &response); err != nil {
		return nil, errors.New("invalid ECR authorization token response")
	}
	for _, authorization := range response.AuthorizationData {
		raw, err := base64.StdEncoding.DecodeString(authorization.AuthorizationToken)
		if err != nil {
			continue
		}
		username, password, ok := strings.Cut(string(raw), ":")
		if ok && username == "AWS" && password != "" {
			return authn.FromConfig(authn.AuthConfig{Username: username, Password: password}), nil
		}
	}
	return nil, errors.New("ECR response contains no usable authorization token")
}

func (a awsClient) credentials(ctx context.Context, region string) (awsCredentials, error) {
	if key := os.Getenv("AWS_ACCESS_KEY_ID"); key != "" || os.Getenv("AWS_SECRET_ACCESS_KEY") != "" {
		return awsCredentials{
			AccessKeyID:     key,
			SecretAccessKey: os.Getenv("AWS_SECRET_ACCESS_KEY"),
			Token:           os.Getenv("AWS_SESSION_TOKEN"),
		}, nil
	}
	if endpoint := os.Getenv("AWS_CONTAINER_CREDENTIALS_FULL_URI"); endpoint != "" {
		return a.containerCredentials(ctx, endpoint)
	}
	if file := os.Getenv("AWS_WEB_IDENTITY_TOKEN_FILE"); file != "" {
		return a.webIdentityCredentials(ctx, region, file)
	}
	if strings.EqualFold(os.Getenv("AWS_EC2_METADATA_DISABLED"), "true") {
		return awsCredentials{}, errors.New("EC2 metadata disabled")
	}
	return a.instanceCredentials(ctx)
}

func (a awsClient) containerCredentials(ctx context.Context, endpoint string) (awsCredentials, error) {
	var creds awsCredentials
	parsed, err := url.Parse(endpoint)
	if err != nil || parsed.User != nil || parsed.Hostname() == "" || !safeContainerEndpoint(parsed) {
		return creds, errors.New("invalid AWS container credential endpoint")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, parsed.String(), nil)
	if err != nil {
		return creds, errors.New("create AWS container credential request")
	}
	if file := os.Getenv("AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE"); file != "" {
		token, err := readToken(file)
		if err != nil {
			return creds, err
		}
		req.Header.Set("Authorization", token)
	}
	return getAWSCredentials(a.metadata, req, "AWS container credentials")
}

func safeContainerEndpoint(u *url.URL) bool {
	if u.Scheme == "https" {
		return true
	}
	if u.Scheme != "http" {
		return false
	}
	host := u.Hostname()
	return host == "localhost" || net.ParseIP(host).IsLoopback() ||
		host == "169.254.170.2" || host == "169.254.170.23" || host == "fd00:ec2::23"
}

func (a awsClient) webIdentityCredentials(ctx context.Context, region, file string) (awsCredentials, error) {
	var creds awsCredentials
	role := os.Getenv("AWS_ROLE_ARN")
	if role == "" {
		return creds, errors.New("AWS_ROLE_ARN is required for web identity")
	}
	token, err := readToken(file)
	if err != nil {
		return creds, err
	}
	session := os.Getenv("AWS_ROLE_SESSION_NAME")
	if session == "" {
		session = "recense-ecr"
	}
	form := url.Values{
		"Action":           {"AssumeRoleWithWebIdentity"},
		"Version":          {"2011-06-15"},
		"RoleArn":          {role},
		"RoleSessionName":  {session},
		"WebIdentityToken": {token},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://sts."+region+".amazonaws.com/", strings.NewReader(form.Encode()))
	if err != nil {
		return creds, errors.New("create AWS web identity request")
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	data, err := awsRequest(a.service, req, "AWS web identity credentials")
	if err != nil {
		return creds, err
	}
	var response struct {
		Credentials awsCredentials `xml:"AssumeRoleWithWebIdentityResult>Credentials"`
	}
	if err := xml.Unmarshal(data, &response); err != nil {
		return creds, errors.New("invalid AWS web identity response")
	}
	return response.Credentials, nil
}

func (a awsClient) instanceCredentials(ctx context.Context) (awsCredentials, error) {
	const endpoint = "http://169.254.169.254/latest/"
	var creds awsCredentials
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, endpoint+"api/token", nil)
	if err != nil {
		return creds, err
	}
	req.Header.Set("X-aws-ec2-metadata-token-ttl-seconds", "60")
	data, err := awsRequest(a.metadata, req, "EC2 metadata token")
	if err != nil {
		return creds, err
	}
	token := strings.TrimSpace(string(data))
	if token == "" || strings.ContainsAny(token, "\r\n") {
		return creds, errors.New("invalid EC2 metadata token")
	}

	const rolePath = "meta-data/iam/security-credentials/"
	req, err = http.NewRequestWithContext(ctx, http.MethodGet, endpoint+rolePath, nil)
	if err != nil {
		return creds, err
	}
	req.Header.Set("X-aws-ec2-metadata-token", token)
	data, err = awsRequest(a.metadata, req, "EC2 metadata IAM role")
	if err != nil {
		return creds, err
	}
	role := strings.TrimSpace(string(data))
	if !iamRole.MatchString(role) || role == "." || role == ".." {
		return creds, errors.New("invalid EC2 metadata IAM role")
	}
	req, err = http.NewRequestWithContext(ctx, http.MethodGet, endpoint+rolePath+url.PathEscape(role), nil)
	if err != nil {
		return creds, err
	}
	req.Header.Set("X-aws-ec2-metadata-token", token)
	return getAWSCredentials(a.metadata, req, "EC2 instance credentials")
}

func getAWSCredentials(client *http.Client, req *http.Request, operation string) (awsCredentials, error) {
	var creds awsCredentials
	data, err := awsRequest(client, req, operation)
	if err != nil {
		return creds, err
	}
	if err := json.Unmarshal(data, &creds); err != nil {
		return creds, fmt.Errorf("invalid %s response", operation)
	}
	return creds, nil
}

func readToken(name string) (string, error) {
	file, err := os.Open(name)
	if err != nil {
		return "", errors.New("open AWS authorization token file")
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, maxAWSResponseBytes+1))
	token := strings.TrimSpace(string(data))
	if err != nil || len(data) > maxAWSResponseBytes || token == "" || strings.ContainsAny(token, "\r\n") {
		return "", errors.New("invalid AWS authorization token file")
	}
	return token, nil
}

// Return status codes without response bodies, which may contain secrets.
func awsRequest(client *http.Client, req *http.Request, operation string) ([]byte, error) {
	resp, err := client.Do(req)
	if err != nil {
		if ctxErr := req.Context().Err(); ctxErr != nil {
			return nil, ctxErr
		}
		return nil, fmt.Errorf("request %s failed", operation)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s returned HTTP %d", operation, resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxAWSResponseBytes+1))
	if err != nil || len(data) > maxAWSResponseBytes {
		return nil, fmt.Errorf("cannot read %s response within size limit", operation)
	}
	return data, nil
}

func signECR(req *http.Request, payload, region string, creds awsCredentials, now time.Time) {
	date := now.Format("20060102")
	timestamp := now.Format("20060102T150405Z")
	req.Header.Set("X-Amz-Date", timestamp)
	headers := "content-type:" + req.Header.Get("Content-Type") + "\n" +
		"host:" + req.URL.Host + "\n" +
		"x-amz-date:" + timestamp + "\n"
	signed := "content-type;host;x-amz-date"
	if creds.Token != "" {
		req.Header.Set("X-Amz-Security-Token", creds.Token)
		headers += "x-amz-security-token:" + creds.Token + "\n"
		signed += ";x-amz-security-token"
	}
	headers += "x-amz-target:" + req.Header.Get("X-Amz-Target") + "\n"
	signed += ";x-amz-target"
	bodyHash := sha256.Sum256([]byte(payload))
	canonical := fmt.Sprintf("POST\n/\n\n%s\n%s\n%x", headers, signed, bodyHash)
	canonicalHash := sha256.Sum256([]byte(canonical))
	scope := date + "/" + region + "/ecr/aws4_request"
	toSign := fmt.Sprintf("AWS4-HMAC-SHA256\n%s\n%s\n%x", timestamp, scope, canonicalHash)

	key := hmacSHA256([]byte("AWS4"+creds.SecretAccessKey), date)
	key = hmacSHA256(key, region)
	key = hmacSHA256(key, "ecr")
	key = hmacSHA256(key, "aws4_request")
	signature := hex.EncodeToString(hmacSHA256(key, toSign))
	req.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential="+creds.AccessKeyID+"/"+scope+
		", SignedHeaders="+signed+", Signature="+signature)
}

func hmacSHA256(key []byte, message string) []byte {
	mac := hmac.New(sha256.New, key)
	_, _ = io.WriteString(mac, message)
	return mac.Sum(nil)
}
