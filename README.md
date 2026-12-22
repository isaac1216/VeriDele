# VeriDele

VeriDele lets agents delegate tool access across service domains. Each service domain verifies calls locally and enforces tool permissions, call quotas, and parameter bounds.

The Rust implementation exposes a C API. The Python experiment harness uses fixed configurations and inputs from `configs/` and `inputs/`.

## Experiments

- **E1**: Catalog size, delegation depth, leaf fanout, and service domains
- **E2**: Session length and parameter history
- **E3**: Ablation study
- **E4**: AgentDojo replay and shared prefix reuse
- **E5**: Authorization and state consistency checks

## Quick start

Clone this repository onto a native Linux filesystem and run the commands from its root. You need Python 3.10, venv, Rust 1.100.1, GCC, Git, patch, pkg-config, and development headers for OpenSSL, libffi, and libcjson.

```sh
bash scripts/setup_env.sh
bash scripts/reproduce.sh --smoke
bash scripts/reproduce.sh --new
```

`--smoke` checks a small sample. `--new` runs all five experiments from a clean Git checkout. Use `--e1-only` through `--e5-only` for one. Each experiment writes to `results/paper-eN/<run>/`. E5 uses local snapshots to check verifier state and records each decision in `raw/decisions-final.csv`.

## Third-party sources

| Dependency | Version or commit | Use |
|---|---|---|
| [CapAgent](https://github.com/Yan-ice/CapAgent/tree/main) | `b335d83` | Setup downloads the pinned C sources and headers to `.local/capagent/`. The adapter adds per-session UID checks. This revision has no standalone license file. |
| [DAC](https://github.com/docknetwork/crypto/tree/main/delegatable_credentials) | `0.8.0`, Apache-2.0 | The adapter uses Dock's unmodified `delegatable_credentials` crate with `std` enabled and parallel execution disabled. |
| [FDAAC-CR](https://github.com/XieMin-snnu/FDAAC-CR-from-SPSEQ-VC/tree/main) | `0f09f64`, Apache-2.0 | Benchmarks use the Rust port. Only the local Python reference used for decision checks receives patches. |
| [bplib](https://github.com/caro3801/bplib/tree/129533b70867ff73d9d84a206ecfd95ad77c0a5c) | `129533b`, LGPL | The Python reference uses the bundled bplib sources. |
| [AgentDojo](https://pypi.org/project/agentdojo/0.1.35/) | `0.1.35` | E4 uses the task inventory for benchmark v1.2.2 with package-relative source paths. |

`Cargo.lock` and `requirements.lock` pin the Rust and Python dependencies.

## License

VeriDele is licensed under the [Apache License 2.0](LICENSE).
Third-party components retain their respective licenses.
