package k8s

import (
	"context"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

const testToken = "test-service-account-secret"

func tlsDiscovery(t *testing.T, handler http.HandlerFunc) (*httptest.Server, Config) {
	t.Helper()
	server := httptest.NewTLSServer(handler)
	t.Cleanup(server.Close)
	tokenFile := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokenFile, []byte(testToken+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	return server, Config{
		NodeName: "worker-1", APIServer: server.URL,
		TokenFile: tokenFile, HTTPClient: server.Client(),
	}
}

func TestDiscoverNodeContainersPaginatesFiltersAndSorts(t *testing.T) {
	const firstCursor = "page+1/=&"
	const secondCursor = "page+2/=&"
	debugDigest := "sha256:" + strings.Repeat("a", 64)
	cursors := make(chan string, 3)
	_, cfg := tlsDiscovery(t, func(w http.ResponseWriter, r *http.Request) {
		query := r.URL.Query()
		if r.Method != http.MethodGet || r.URL.Path != "/api/v1/pods" ||
			query.Get("fieldSelector") != "spec.nodeName=worker-1" || query.Get("limit") != "200" {
			t.Errorf("unexpected Pod list request: %s %s", r.Method, r.URL)
		}
		if r.Header.Get("Authorization") != "Bearer "+testToken {
			t.Error("missing or incorrect bearer token")
		}
		cursor := query.Get("continue")
		select {
		case cursors <- cursor:
		default:
			t.Error("too many Pod list requests")
			http.Error(w, "unexpected request", http.StatusInternalServerError)
			return
		}
		switch cursor {
		case "":
			if query.Has("continue") {
				t.Error("first request included a continuation token")
			}
			fmt.Fprintf(w, `{"kind":"PodList","apiVersion":"v1","metadata":{"continue":%q},"items":[
				{"metadata":{"namespace":"prod","name":"api","uid":"p1"},"status":{"containerStatuses":[
					{"name":"app","containerID":"containerd://3","image":"prod/api:latest","imageID":"config-3","state":{"running":{"startedAt":"2026-01-01T00:00:00Z"}}},
					{"name":"waiting","containerID":"containerd://4","state":{"waiting":{}}},
					{"name":"terminated","containerID":"containerd://5","state":{"terminated":{}}},
					{"name":"unknown","containerID":"containerd://6","state":{"running":null}},
					{"name":"unset","containerID":"containerd://7"}
				],"initContainerStatuses":[
					{"name":"init","containerID":"cri-o://2","image":"setup:latest","state":{"running":{}}},
					{"name":"done","containerID":"cri-o://8","state":{"terminated":{}}},
					{"name":"blocked","containerID":"cri-o://9","state":{"waiting":{}}}
				],"ephemeralContainerStatuses":[
					{"name":"debug","containerID":"docker://10","image":"prod/debug:latest","imageID":"docker-pullable://prod/debug@%s","state":{"running":{}}},
					{"name":"invalid","containerID":"docker://13","imageID":"prod/debug@sha256:nope","state":{"running":{}}},
					{"name":"stopped","containerID":"docker://14","state":{"terminated":{}}},
					{"name":"pending","containerID":"docker://15","state":{"waiting":{}}}
				]}}
			]}`, firstCursor, debugDigest)
		case firstCursor:
			fmt.Fprintf(w, `{"items":null,"metadata":{"continue":%q}}`, secondCursor)
		case secondCursor:
			io.WriteString(w, `{"items":[
				{"metadata":{"namespace":"prod","name":"worker","uid":"p2"},"status":{"containerStatuses":[
					{"name":"app","containerID":"docker://11","state":{"running":{}}}
				]}},
				{"metadata":{"namespace":"dev","name":"worker","uid":"p3"},"status":{"containerStatuses":[
					{"name":"app","containerID":"12","state":{"running":{}}}
				]}},
				{"metadata":{"namespace":"prod","name":"api","uid":"p1"},"status":{"containerStatuses":[
					{"name":"app","containerID":"containerd://1","state":{"running":{}}}
				]}}
			],"metadata":{}}`)
		default:
			t.Error("unexpected continuation token")
			http.Error(w, "unexpected continuation token", http.StatusBadRequest)
		}
	})

	got, err := DiscoverNodeContainers(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	want := []Container{
		{ID: "12", Runtime: "kubernetes", Name: "app", PodName: "worker", PodNamespace: "dev", PodUID: "p3"},
		{ID: "1", Runtime: "containerd", Name: "app", PodName: "api", PodNamespace: "prod", PodUID: "p1"},
		{ID: "3", Runtime: "containerd", Name: "app", ImageName: "prod/api:latest", ImageID: "config-3", PodName: "api", PodNamespace: "prod", PodUID: "p1"},
		{ID: "10", Runtime: "docker", Name: "debug", ImageName: "prod/debug:latest", ImageID: "prod/debug@" + debugDigest, ImageReference: "prod/debug@" + debugDigest, PodName: "api", PodNamespace: "prod", PodUID: "p1"},
		{ID: "2", Runtime: "cri-o", Name: "init", ImageName: "setup:latest", PodName: "api", PodNamespace: "prod", PodUID: "p1"},
		{ID: "13", Runtime: "docker", Name: "invalid", ImageID: "prod/debug@sha256:nope", PodName: "api", PodNamespace: "prod", PodUID: "p1"},
		{ID: "11", Runtime: "docker", Name: "app", PodName: "worker", PodNamespace: "prod", PodUID: "p2"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("containers = %+v, want %+v", got, want)
	}
	if len(cursors) != 3 || <-cursors != "" || <-cursors != firstCursor || <-cursors != secondCursor {
		t.Fatal("unexpected sequence of continuation tokens")
	}
}

func TestDiscoverNodeContainersReloadsToken(t *testing.T) {
	const rotated = "rotated-service-account-secret"
	auth := make(chan string, 2)
	_, cfg := tlsDiscovery(t, func(w http.ResponseWriter, r *http.Request) {
		select {
		case auth <- r.Header.Get("Authorization"):
		default:
			t.Error("too many Pod list requests")
		}
		io.WriteString(w, `{"items":[]}`)
	})

	if _, err := DiscoverNodeContainers(t.Context(), cfg); err != nil {
		t.Fatal(err)
	}
	newPath := cfg.TokenFile + ".new"
	if err := os.WriteFile(newPath, []byte(rotated+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(newPath, cfg.TokenFile); err != nil {
		t.Fatal(err)
	}
	if _, err := DiscoverNodeContainers(t.Context(), cfg); err != nil {
		t.Fatal(err)
	}
	if len(auth) != 2 || <-auth != "Bearer "+testToken || <-auth != "Bearer "+rotated {
		t.Fatal("discovery did not send the current token on each call")
	}
}

func TestDiscoverNodeContainersNormalizesImageIDs(t *testing.T) {
	const repo = "registry.example:5000/path/image"
	manifest := "sha256:" + strings.Repeat("a1", 32)
	ref := repo + "@" + manifest
	configID := "sha256:" + strings.Repeat("b2", 32)
	uppercaseRef := repo + "@sha256:" + strings.Repeat("A1", 32)
	invalidRef := repo + "@sha256:" + strings.Repeat("g", 64)
	cases := []struct {
		name, image, imageID, wantID, wantRef string
	}{
		{"docker-pullable prefix", repo + ":tag", "docker-pullable://" + ref, ref, ref},
		{"registry digest", repo + ":tag", ref, ref, ref},
		{"config ID", repo + ":tag", configID, configID, ""},
		{"image digest fallback", ref, configID, configID, ref},
		{"status digest takes priority", repo + "@" + configID, ref, ref, ref},
		{"uppercase digest", repo + ":tag", uppercaseRef, uppercaseRef, ref},
		{"non-hex digest", repo + ":tag", invalidRef, invalidRef, ""},
		{"short digest", repo + ":tag", repo + "@sha256:abc", repo + "@sha256:abc", ""},
		{"missing repository", repo + ":tag", "@" + manifest, "@" + manifest, ""},
		{"malformed image digest", invalidRef, configID, configID, ""},
		{"missing image ID", repo + ":tag", "", "", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, cfg := tlsDiscovery(t, func(w http.ResponseWriter, _ *http.Request) {
				fmt.Fprintf(w, `{"items":[{"status":{"containerStatuses":[
					{"name":"app","image":%q,"imageID":%q,"state":{"running":{}}}
				]}}]}`, tc.image, tc.imageID)
			})
			containers, err := DiscoverNodeContainers(t.Context(), cfg)
			if err != nil {
				t.Fatal(err)
			}
			if len(containers) != 1 {
				t.Fatalf("got %d containers, want 1", len(containers))
			}
			got := containers[0]
			if got.ImageName != tc.image || got.ImageID != tc.wantID || got.ImageReference != tc.wantRef {
				t.Fatalf("image = (%q, %q, %q), want (%q, %q, %q)", got.ImageName, got.ImageID, got.ImageReference,
					tc.image, tc.wantID, tc.wantRef)
			}
		})
	}
}

func TestDiscoverNodeContainersErrorsRedactToken(t *testing.T) {
	cases := []struct {
		name string
		code int
		body string
		want string
	}{
		{"non-200", http.StatusForbidden, testToken, "HTTP 403"},
		{"invalid JSON", http.StatusOK, `{"items":[` + testToken + `]}`, "JSON"},
		{"truncated JSON", http.StatusOK, `{"items":[]`, "JSON"},
		{"trailing data", http.StatusOK, `{"items":[]} "` + testToken + `"`, "JSON"},
		{"wrong list type", http.StatusOK, `{"items":"` + testToken + `"}`, "JSON"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, cfg := tlsDiscovery(t, func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Query().Get("continue") == "" {
					fmt.Fprintf(w, `{"metadata":{"continue":%q},"items":[{"status":{"containerStatuses":[
						{"containerID":"containerd://1","state":{"running":{}}}
					]}}]}`, testToken)
					return
				}
				w.WriteHeader(tc.code)
				io.WriteString(w, tc.body)
			})
			got, err := DiscoverNodeContainers(t.Context(), cfg)
			if err != nil && strings.Contains(err.Error(), testToken) {
				t.Fatal("error exposed the bearer token")
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %v, want %q", err, tc.want)
			}
			if len(got) != 0 {
				t.Fatalf("returned partial results on failure: %+v", got)
			}
		})
	}
}

func TestDiscoverNodeContainersBoundsResponse(t *testing.T) {
	const list = `{"items":[]}`
	const chunkSize = 32 << 10
	chunk := strings.Repeat(" ", chunkSize)
	for _, size := range []int{maxPageBytes, maxPageBytes + 1} {
		t.Run(fmt.Sprint(size), func(t *testing.T) {
			_, cfg := tlsDiscovery(t, func(w http.ResponseWriter, _ *http.Request) {
				io.WriteString(w, list)
				w.(http.Flusher).Flush()
				for remaining := size - len(list); remaining > 0; remaining -= chunkSize {
					if _, err := io.WriteString(w, chunk[:min(remaining, chunkSize)]); err != nil {
						return
					}
				}
			})
			_, err := DiscoverNodeContainers(t.Context(), cfg)
			if size == maxPageBytes && err != nil {
				t.Fatalf("response at the limit failed: %v", err)
			}
			if size > maxPageBytes && (err == nil || !strings.Contains(err.Error(), "response exceeds")) {
				t.Fatalf("error = %v, want response limit error", err)
			}
		})
	}
}

func TestDiscoverNodeContainersUsesInClusterAddressAndCA(t *testing.T) {
	server, cfg := tlsDiscovery(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+testToken {
			t.Error("missing or incorrect bearer token")
		}
		io.WriteString(w, `{"items":[]}`)
	})
	endpoint, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	host, port, err := net.SplitHostPort(endpoint.Host)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("KUBERNETES_SERVICE_HOST", host)
	t.Setenv("KUBERNETES_SERVICE_PORT_HTTPS", port)
	t.Setenv("KUBERNETES_SERVICE_PORT", "")
	cfg.APIServer = ""
	cfg.HTTPClient = nil
	cfg.CAFile = filepath.Join(t.TempDir(), "ca.crt")
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	if err := os.WriteFile(cfg.CAFile, ca, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := DiscoverNodeContainers(t.Context(), cfg); err != nil {
		t.Fatal(err)
	}
}

func TestDiscoverNodeContainersRejectsRedirect(t *testing.T) {
	_, cfg := tlsDiscovery(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/pods" {
			t.Error("followed API server redirect")
			io.WriteString(w, `{"items":[]}`)
			return
		}
		http.Redirect(w, r, "/redirected", http.StatusFound)
	})
	_, err := DiscoverNodeContainers(t.Context(), cfg)
	if err == nil || !strings.Contains(err.Error(), "HTTP 302") {
		t.Fatalf("error = %v, want HTTP 302", err)
	}
}

func TestDiscoverNodeContainersRejectsRepeatedCursor(t *testing.T) {
	_, cfg := tlsDiscovery(t, func(w http.ResponseWriter, _ *http.Request) {
		io.WriteString(w, `{"metadata":{"continue":"repeat"},"items":[]}`)
	})
	_, err := DiscoverNodeContainers(t.Context(), cfg)
	if err == nil || !strings.Contains(err.Error(), "repeated a continuation token") {
		t.Fatalf("error = %v, want repeated continuation token", err)
	}
}

func TestDiscoverNodeContainersRequiresNode(t *testing.T) {
	_, err := DiscoverNodeContainers(context.Background(), Config{})
	if err == nil || !strings.Contains(err.Error(), "node name is required") {
		t.Fatalf("error = %v, want required node name", err)
	}
}
