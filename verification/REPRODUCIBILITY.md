# Reproducing the v2.1.2 TLC verification

This guide describes how to inspect and reproduce the finite model-checking runs reported for ZT-AEF v2.1.2.

## Obtain the verification materials

Download **ZT-AEF_v2_1_2_Native_TLC_Verification_Package.zip** from the [v2.1.2 GitHub release](https://github.com/hillsandoceans0/ZT-AEF/releases/tag/v2.1.2) and extract it into a working directory.

The package contains the TLA+ specifications, TLC configurations, TLC tool JAR, execution logs, manifest, and verification report. The repository's `formal/` directory contains the principal specifications and configuration files; use the release package for the complete recorded run bundle.

## Requirements

- Java runtime compatible with the bundled TLC tool. The recorded runs used Java 21.
- A terminal or command prompt.
- Sufficient memory for the selected state-space exploration.

Check Java with:

```sh
java -version
```

## Run the replay models

From the extracted package directory, use the corresponding model and configuration pair. Adjust paths if your extraction layout differs.

```sh
java -jar tla2tools.jar -config ZTReplay_atomic.cfg ZTReplay.tla
java -jar tla2tools.jar -config ZTReplay_split.cfg ZTReplay.tla
java -jar tla2tools.jar -config ZTReplay_local.cfg ZTReplay.tla
```

Expected interpretation:

- **Atomic shared cache:** completes without an invariant violation in the finite model.
- **Split check-then-commit:** TLC is expected to report the modeled duplicate-acceptance counterexample.
- **Independent local caches:** TLC is expected to report the modeled duplicate-acceptance counterexample.

The counterexamples in the latter two runs are intentional findings, not successful invariant checks.

## Run the session models

```sh
java -jar tla2tools.jar -config ZTSession_small.cfg ZTSession.tla
java -jar tla2tools.jar -config ZTSession_TLC.cfg ZTSession_TLC.tla
```

Both documented finite configurations completed without TLC errors. The quotient model groups evidence values F and U because they have identical authorization-guard outcomes in that model. The original three-valued model was separately checked in the smaller one-nonce/one-flow configuration.

## Important incomplete run

The full original three-valued, two-nonce/two-flow session configuration was attempted but not completed because of state-space growth. Do not report it as passing.

## Audit the recorded results

Before drawing conclusions, inspect:

- The run logs for TLC completion messages, generated/distinct state counts, and any invariant violations.
- The verification manifest for artifact names and recorded hashes.
- The PDF report for the exact scope, results, and limitations.

## Scope

These checks apply only to the supplied abstract TLA+ models and finite configurations. They do not prove production implementation security or validate cryptographic primitives, key management, hardware attestation, distributed-cache failure behavior, physical clock bounds, or real-world policy correctness. See [VERIFICATION_SCOPE.md](VERIFICATION_SCOPE.md).
