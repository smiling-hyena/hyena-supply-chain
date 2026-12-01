# Common runtime module

`certificates.py` provides the SNI validation and OpenSSL server certificate issuance
used by the PyPI sinkhole and the npm netsim. The repository root must be on the Python import path,
and this package is also copied into both Docker images.

CA preparation and caching/locking are managed by the caller. Certificate validity periods stay as before:
2 days for PyPI, 365 days for npm. Both use the same SAN and serverAuth extensions,
and each OpenSSL command is aborted after 15 seconds. An issuance failure is raised as OSError.
File names use the SHA-256 of the hostname, so long hostnames do not collide.

On the VM the location depends on the layout. In the `shared` layout it sits in `dast/dast_common` next to npm and PyPI,
and in the `flat` layout it is kept as a copy inside each runtime tree (`hyena_dast.vm_layout`).

The npm netsim image is built by `npm/sandbox/build-base.sh`. This script gathers only the `dast_common` and netsim files
from whichever of the two exists to create the build context. Because the per-run build in `npm/run.sh` uses
`--network=none`, it cannot rebuild the netsim itself. If the source containing the common module is
newer than the image, it tells you to run `build-base.sh` again and stops the run.
