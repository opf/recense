# Third-party software

`recense-worker` embeds the following Go libraries for software cataloging, vulnerability matching, and OCI image inspection:

- Syft v1.56.0, Copyright Anchore, Inc., Apache-2.0: https://github.com/anchore/syft
- Grype v0.121.0, Copyright Anchore, Inc., Apache-2.0: https://github.com/anchore/grype
- go-containerregistry v0.22.1, Copyright Google LLC, Apache-2.0: https://github.com/google/go-containerregistry

All Go dependencies and exact versions are recorded in `go.mod` and `go.sum`.
