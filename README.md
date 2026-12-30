# Aseryx Enclave

The workload that Aseryx runs inside an AMD SEV-SNP confidential container on Azure Container
Instances. It computes Aseryx Dataset Assessments, threshold answers and dispute checks over a dataset's decrypted
bytes without any operator, Aseryx included, being able to read them. One container runs one job and
exits.

This repository is public so anyone can inspect the code the owner consents to.

## Setup

Requirements: Rust 1.97.1 (the version the `Dockerfile` builds with), `jq` and `curl` for the
circuit download, Python 3 for the policy tests, cargo-deny 0.20.2 for the advisory check and gitleaks
for the secret scan.

```bash
git clone https://github.com/Aseryx/aseryx_enclave.git
cd aseryx_enclave
make circuits        # downloads the circuit artifacts and checks them against harness/circuit-pins.json
```

## Usage

The workload runs only inside its container group, with the settings its policy fixes. See
[Settings](WORKLOAD.md#settings).

| Path | Contents |
| --- | --- |
| `harness/` | The workload |
| `engine/`, `engine-native/` | The pinned aseryx-engine static library and its bindings |
| `scripts/` | Circuit download and policy anchoring and checks |

## Checks

`make check` runs format, clippy with warnings as errors, the tests against the pinned circuits and
the engine goldens, the docs build, the policy tests, the advisory check (`deny.toml`) and a secret
scan. `make help` lists each target.

## Documentation

- What the workload must do: [`specs/`](specs/)
- The steps of a job, job kinds, consent, settings, image and release: [`WORKLOAD.md`](WORKLOAD.md)

## License

This code is public so that anyone can inspect it. Copyright Aseryx. All rights reserved. No license is
given to use, copy, change or distribute it.

Code adapted from other projects is marked in its file and keeps its own license. The license of `ark-circom` is
[`licenses/ark-circom/LICENSE-MIT`](licenses/ark-circom/LICENSE-MIT).
