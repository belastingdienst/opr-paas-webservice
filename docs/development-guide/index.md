# Developer guide

The service requires the Go version specified in `go.mod`. Run `go test ./...` and `go vet ./...` for unit tests and static checks. `make help` lists the available targets; `make image-build` builds the container image.

## Local cluster

The [local development guide](https://github.com/belastingdienst/opr-paas-webservice/blob/main/DEVELOPMENT.md) describes the kind setup, port forwarding and rebuilding. `make setup-e2e` creates a fresh kind cluster, stages the operator, builds and loads the image, and deploys the test webservice. It deletes an existing default kind cluster as part of setup. It requires Docker (or Podman via `CONTAINER_TOOL=podman`), kubectl, Go and network access to obtain dependencies. The checked-in manifests are test fixtures.

The `test-e2e` Make target is currently a placeholder, not an automated end-to-end test. Check the service manually as described in the local guide and [user guide](../user-guide/index.md).

## Documentation

The documentation follows the operator's Overview, Administrator Guide, User Guide, Developer Guide and About structure. Install the dependencies in `requirements.txt`, then run `mkdocs serve` for local preview or `mkdocs build --strict` to validate the site. See the operator's [documentation contribution guide](https://github.com/belastingdienst/opr-paas/blob/main/docs/development-guide/60_writing-documentation.md) for its conventions.
