// Package k8s discovers running containers through the Kubernetes Pod API.
package k8s

import (
	"cmp"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"
)

const (
	serviceAccountDir = "/var/run/secrets/kubernetes.io/serviceaccount"
	maxPageBytes      = 16 << 20
)

type Config struct {
	NodeName   string       // Required. Selects Pods by spec.nodeName.
	APIServer  string       // Defaults to the in-cluster HTTPS service address.
	TokenFile  string       // Defaults to the mounted ServiceAccount token.
	CAFile     string       // Defaults to the mounted ServiceAccount CA bundle.
	HTTPClient *http.Client // Optional override, including TLS configuration.
}

type Container struct {
	ID             string // Container ID without the runtime scheme.
	Runtime        string // Runtime scheme, or kubernetes if absent.
	Name           string
	ImageName      string
	ImageID        string // Status imageID without the docker-pullable prefix.
	ImageReference string // Registry digest reference, if present.
	PodName        string
	PodNamespace   string
	PodUID         string
}

type pod struct {
	Metadata struct {
		Name      string `json:"name"`
		Namespace string `json:"namespace"`
		UID       string `json:"uid"`
	} `json:"metadata"`
	Status struct {
		Containers          []containerStatus `json:"containerStatuses"`
		InitContainers      []containerStatus `json:"initContainerStatuses"`
		EphemeralContainers []containerStatus `json:"ephemeralContainerStatuses"`
	} `json:"status"`
}

type containerStatus struct {
	ID      string `json:"containerID"`
	Name    string `json:"name"`
	Image   string `json:"image"`
	ImageID string `json:"imageID"`
	State   struct {
		Running *struct{} `json:"running"`
	} `json:"state"`
}

// DiscoverNodeContainers lists running regular, init, and ephemeral containers on a node.
func DiscoverNodeContainers(ctx context.Context, cfg Config) ([]Container, error) {
	if strings.TrimSpace(cfg.NodeName) == "" {
		return nil, errors.New("Kubernetes node name is required")
	}
	endpoint, err := podsURL(cfg.APIServer)
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(cmp.Or(cfg.TokenFile, serviceAccountDir+"/token"))
	if err != nil {
		return nil, errors.New("could not read Kubernetes ServiceAccount token file")
	}
	token := strings.TrimSpace(string(data))
	if token == "" {
		return nil, errors.New("Kubernetes ServiceAccount token file is empty")
	}

	client := cfg.HTTPClient
	if client == nil {
		client, err = serviceAccountClient(cmp.Or(cfg.CAFile, serviceAccountDir+"/ca.crt"))
		if err != nil {
			return nil, err
		}
		defer client.CloseIdleConnections()
	}
	// Keep the bearer token on the configured API endpoint.
	requestClient := *client
	requestClient.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}

	query := url.Values{"fieldSelector": {"spec.nodeName=" + cfg.NodeName}, "limit": {"200"}}
	var containers []Container
	seen := make(map[string]struct{})
	for {
		endpoint.RawQuery = query.Encode()
		cursor, err := getPage(ctx, &requestClient, endpoint.String(), token, &containers)
		if err != nil {
			return nil, err
		}
		if cursor == "" {
			break
		}
		if _, ok := seen[cursor]; ok {
			return nil, errors.New("Kubernetes Pod list repeated a continuation token")
		}
		seen[cursor] = struct{}{}
		query.Set("continue", cursor)
	}

	slices.SortFunc(containers, func(a, b Container) int {
		return cmp.Or(cmp.Compare(a.PodNamespace, b.PodNamespace), cmp.Compare(a.PodName, b.PodName),
			cmp.Compare(a.Name, b.Name), cmp.Compare(a.ID, b.ID))
	})
	return containers, nil
}

func podsURL(server string) (*url.URL, error) {
	if server == "" {
		host := os.Getenv("KUBERNETES_SERVICE_HOST")
		port := cmp.Or(os.Getenv("KUBERNETES_SERVICE_PORT_HTTPS"), os.Getenv("KUBERNETES_SERVICE_PORT"))
		if host == "" || port == "" {
			return nil, errors.New("Kubernetes service host and port are required when APIServer is unset")
		}
		server = "https://" + net.JoinHostPort(host, port)
	}
	endpoint, err := url.Parse(server)
	if err != nil || endpoint.Scheme != "https" || endpoint.Hostname() == "" || endpoint.User != nil ||
		endpoint.RawQuery != "" || endpoint.ForceQuery || endpoint.Fragment != "" {
		return nil, errors.New("Kubernetes APIServer must be an HTTPS URL without credentials, query, or fragment")
	}
	return endpoint.JoinPath("api/v1/pods"), nil
}

func serviceAccountClient(caFile string) (*http.Client, error) {
	pem, err := os.ReadFile(caFile)
	if err != nil {
		return nil, errors.New("could not read Kubernetes ServiceAccount CA file")
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		return nil, errors.New("Kubernetes ServiceAccount CA file has no valid certificates")
	}
	return &http.Client{
		Transport: &http.Transport{
			TLSClientConfig:   &tls.Config{RootCAs: roots},
			ForceAttemptHTTP2: true,
		},
		Timeout: 30 * time.Second,
	}, nil
}

func getPage(ctx context.Context, client *http.Client, endpoint, token string, containers *[]Container) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return "", errors.New("could not create Kubernetes Pod list request")
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json")
	response, err := client.Do(req)
	if err != nil {
		// Transport errors can include the request URL or headers.
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		if errors.Is(err, context.DeadlineExceeded) {
			return "", fmt.Errorf("Kubernetes Pod list request: %w", context.DeadlineExceeded)
		}
		var certErr *tls.CertificateVerificationError
		if errors.As(err, &certErr) {
			return "", errors.New("could not verify Kubernetes API server certificate")
		}
		return "", errors.New("Kubernetes Pod list request failed")
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return "", fmt.Errorf("Kubernetes Pod list returned HTTP %d", response.StatusCode)
	}

	body := &io.LimitedReader{R: response.Body, N: maxPageBytes + 1}
	cursor, err := decodePage(body, containers)
	if body.N == 0 {
		return "", fmt.Errorf("Kubernetes Pod list response exceeds %d bytes", maxPageBytes)
	}
	if err != nil {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		// JSON errors can include text from the response.
		return "", errors.New("could not decode Kubernetes Pod list JSON")
	}
	return cursor, nil
}

func decodePage(reader io.Reader, containers *[]Container) (string, error) {
	decoder := json.NewDecoder(reader)
	if token, err := decoder.Token(); err != nil || token != json.Delim('{') {
		return "", errors.New("expected a Pod list object")
	}
	var metadata struct {
		Continue string `json:"continue"`
	}
	for decoder.More() {
		field, err := decoder.Token()
		if err != nil {
			return "", err
		}
		switch field {
		case "metadata":
			err = decoder.Decode(&metadata)
		case "items":
			err = decodePods(decoder, containers)
		default:
			var ignored json.RawMessage
			err = decoder.Decode(&ignored)
		}
		if err != nil {
			return "", err
		}
	}
	if _, err := decoder.Token(); err != nil {
		return "", err
	}
	if _, err := decoder.Token(); err != io.EOF {
		return "", errors.New("unexpected data after Pod list")
	}
	return metadata.Continue, nil
}

func decodePods(decoder *json.Decoder, containers *[]Container) error {
	token, err := decoder.Token()
	if err != nil || token == nil {
		return err
	}
	if token != json.Delim('[') {
		return errors.New("expected a Pod array")
	}
	for decoder.More() {
		// Decode one Pod at a time to avoid buffering the full page or retaining Pod specs.
		var p pod
		if err := decoder.Decode(&p); err != nil {
			return err
		}
		for _, statuses := range [][]containerStatus{p.Status.Containers, p.Status.InitContainers, p.Status.EphemeralContainers} {
			for _, status := range statuses {
				if status.State.Running != nil {
					*containers = append(*containers, p.container(status))
				}
			}
		}
	}
	_, err = decoder.Token()
	return err
}

func (p *pod) container(status containerStatus) Container {
	runtime, id, found := strings.Cut(status.ID, "://")
	if !found {
		runtime, id = "kubernetes", status.ID
	}
	imageID := strings.TrimPrefix(status.ImageID, "docker-pullable://")
	reference := digestReference(imageID)
	if reference == "" && isSHA256Digest(imageID) {
		reference = digestReference(status.Image)
	}
	return Container{
		ID: id, Runtime: runtime, Name: status.Name,
		ImageName: status.Image, ImageID: imageID, ImageReference: reference,
		PodName: p.Metadata.Name, PodNamespace: p.Metadata.Namespace, PodUID: p.Metadata.UID,
	}
}

func digestReference(image string) string {
	repo, digest, found := strings.Cut(image, "@")
	if !found || repo == "" || strings.ContainsAny(repo, " \t\r\n") || strings.Contains(repo, "://") || !isSHA256Digest(digest) {
		return ""
	}
	return repo + "@" + strings.ToLower(digest)
}

func isSHA256Digest(digest string) bool {
	value, found := strings.CutPrefix(digest, "sha256:")
	var decoded [32]byte
	if !found || len(value) != hex.EncodedLen(len(decoded)) {
		return false
	}
	_, err := hex.Decode(decoded[:], []byte(value))
	return err == nil
}
