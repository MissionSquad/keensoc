# Gateway delivery

- [x] Implement ingestion, redaction, learning and active routing.
- [x] Verify callback authentication, validation, persistence and replay.
- [x] Verify batching, shutdown and signed Mission Squad requests.
- [x] Run race tests, vet and static and container builds.

## Verification

The Go 1.27.5 Linux race suite exercised all eight OTLP transport combinations and both callback paths. Vet, static Linux compilation and the distroless image build passed. The two-listener integration test used a local Mission Squad stand-in and reopened the SQLite file to verify persisted rules.

## Filter-only log message
- Verify scoping, capture revocation, credential withholding and extraction isolation on service filters.
- Run race suite, vet, build and check the versioned gateway image.

Local checks passed for Go vet, race suite, build and version 0.1.7. Test deployment and per-service activation are separate.
