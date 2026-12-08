# licence-verifier

The program on the device that verifies a licence file offline, using public keys it already holds, before it reads anything inside it.
The contract it meets is the licence specification, kept in the `licence-spec` repository and not here.
The code is written by airlock workers from tickets, each reviewed and merged by a person.
`PROJECT-CONTRACT.md` says what this project provides for airlock to build and test it.

## Build and test

`sh build.sh` installs the locked dependencies (`requirements.lock`) and the package into `out/lib` and writes the launcher `out/bin/licence-verify`.
Tests: `PYTHONPATH=out/lib python3 -m unittest discover -s tests` (after building).
