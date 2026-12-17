# Testing

## Test types

- Unit tests: functional correctness.
- Property tests: randomized invariants (see `pgregory.net/rapid` usage in tests).
- Benchmarks: performance.

## Quick commands

```bash
make test
make test-ci
make test-race
make bench
make coverage
```

These targets build BoringSSL and inject the required CGO flags automatically.

`make test-ci` is the suite CI runs: `make test` in short mode (`go test -short`).
Short mode skips the tests guarded by `testing.Short()` and runs each property
test with a fifth of its checks. The guarded tests are the statistical tests,
the long Diffie-Hellman parameter generation, and, for CGGMP21 and Lindell17
signing, the happy-path tests over dealt shards, over a two-party DKG, and on
P-256. `make test` runs everything.

## Package-specific tests

If you want to run a subset of tests directly with `go test`, you must pass the
same CGO flags used in the Makefile so the BoringSSL headers and static library
are found. Example:

```bash
CGO_CFLAGS="-I$(pwd)/thirdparty/boringssl/include" \
CGO_LDFLAGS="-L$(pwd)/thirdparty/boringssl/build -lcrypto" \
go test ./pkg/hashing/...
```

If you built with a `BUILD_PREFIX` (for example, the Docker workflow uses
`docker-`), update the build path accordingly:
`thirdparty/boringssl/${BUILD_PREFIX}build`.

## Benchmarks

Run all benchmarks:

```bash
make bench
```

Run benchmarks for a subset:

```bash
CGO_CFLAGS="-I$(pwd)/thirdparty/boringssl/include" \
CGO_LDFLAGS="-L$(pwd)/thirdparty/boringssl/build -lcrypto" \
go test ./pkg/hashing/... -bench=. -run=^$
```

## Coverage

Run coverage for all packages:

```bash
make coverage
```

This writes `coverage.out` in the repo root. To view an HTML report:

```bash
go tool cover -html=coverage.out -o coverage.html
```
