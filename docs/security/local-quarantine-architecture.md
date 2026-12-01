# Local Quarantine Architecture

> **This document describes the local (development PC + local VM) isolation design.** In the cloud reference setup, samples are
> kept not on a developer PC or a Windows shared path but on the **LUKS2-encrypted data disk of the analysis VM**.
> The disk key is read from the secret store at boot, only into the startup script process
> (the VM startup script), and the working directory of the opened volume is mounted into the analysis container.
> The quarantine store runs inside it with the same content-addressed storage method described in this document, with the
> `HYENA_POD_QUARANTINE_QUOTA_BYTES` limit and a retention period. Samples are executed only on a separate DAST VM. For the overall structure, see [architecture](../architecture.md).

## Purpose and design

A real package is untrusted data. The Windows development host holds only source, synthetic fixtures, and de-identified
JSON. Once real collection is approved, the originals and extracted copies are kept on the private
disk of a Linux VM dedicated to the Collector/Preparer/SAST.

The design provides the cloud-neutral `ArtifactReference`, the `ArtifactStore` protocol,
`LocalArtifactStore`, a verified single-artifact transfer boundary, a synthetic-only analysis VM, and a DNS-pinning
HTTPS transport. `ArtifactManifest` has no `storage_uri` field. The composition root injects only an `ArtifactStore` and an
`ArtifactReference`; no real path, presigned URL, or credential goes into the contract.

## Trust zones

```text
Windows Host
├─ Git source / synthetic fixture
├─ contracts / sanitized reports
└─ control command
       │ contract JSON only
       ▼
Collector·Preparer·SAST VM
├─ VM-private quarantine
├─ VM-private extraction workspace
└─ no shared host artifact directory
       │ approved single artifact only
       ▼
DAST VM
├─ gVisor or equivalent extra isolation
├─ per-run workspace/network
├─ sinkhole-only network
└─ restore trusted snapshot after cleanup
```

The Collector/SAST VM and the DAST VM are kept separate. The VM's internal artifact disk is not connected to Windows, OneDrive,
Dropbox, SMB, or IDE indexing paths. The host Docker socket and broad host mounts are
not used either.

## Content-addressed storage

`ArtifactReference.artifact_id` is the `sha256:<digest>` of the verified bytes, and the logical URI is
`artifact://quarantine/sha256:<digest>`. The actual file name does not contain the colon, which
cannot be used on Windows. The UUID `analysis_id` identifies a run, and the SHA-256 identifies the immutable content.

`LocalArtifactStore` stores an artifact in this order.

1. Confirm that the root is an explicit root under `data/`.
2. Streaming-write to a UUID-named `.partial`.
3. Verify the byte limit, the expected size, and the SHA-256.
4. If the content already exists, reuse it.
5. Publish without overwriting by using the create-if-absent property of a hard link.
6. Make the finished file read-only.
7. Remove a failed partial without publishing it.

The quota and the artifact size are set at creation. A partial owned by an active lease is excluded
from stale cleanup. The size and SHA-256 are checked again when a finished artifact is read back.

## Collector modes

| Mode | Meaning |
|---|---|
| `disabled` | Both metadata lookup and artifact fetch are forbidden |
| `metadata-only` | Default. Does not receive artifact bytes |
| `artifact-fetch` | Possible only when both the explicit mode and the approval flag are present |

`SystemAddressResolver` and `PinnedHttpsTransport` pin the connection to a verified public IP and verify the TLS certificate against the original
registry hostname. The mock tests verify HTTPS, the registry allowlist, re-verification on every redirect,
blocking of private/link-local/metadata addresses, timeout propagation, the Content-Length and streaming limits,
MIME, SHA-256, and metadata de-identification.

## Gates before real collection

- An automatic gate that checks the private volume and account permissions of the analysis VM
- An automatic gate that checks for the absence of Windows shares, sync, and indexing
- A volume provisioned with an external key, and a synthetic-only VM attestation
- A direct transfer of a harmless synthetic blob from the analysis VM to the DAST VM, checking the SHA-256, size, and `0400` staging
- Cleanup of the transfer folder, with a check that no residue remains
- Per-registry CDN/redirect allowlists approved as the operating policy
- The DNS-pinning transport, verified without an external network
- PostgreSQL job/lease retry and recovery integration tests
- A retention, legal hold, and safe disposal policy
- Separate approval for a small metadata-only run, then for a small artifact-fetch run

## Isolation controls and verification scope

These controls are checked with synthetic tests. Synthetic-only verification does not mean
approval to store or execute real artifacts; real material is handled only after separate approval and a check of the applicable safety conditions.

- Docker and containerd services and sockets disabled on the analysis VM
- No host shared mounts and no Docker socket
- Owner-only permissions on the dedicated storage directory
- Default deny for inbound and outbound in the firewall, with restricted management connections
- `nosuid,nodev,noexec` on the encrypted volume and read-only artifacts
- File fingerprint and size checks before and after transfer, and cleanup of the per-run transfer folder

A setup that permanently stores the key and the encrypted volume in the same VM image, or opens them automatically, is not an operational candidate.
Past snapshots containing such a setup are also treated as synthetic-only, and no real artifact is put in them.
A virtual volume on the same physical host does not provide a separate physical failure domain or an independent key management system.
Keys and existing material are not deleted or rotated without separate approval.

### Automating the switch to the external-key method

`scripts/isolation/Manage-AnalysisVm.ps1` and the Linux control scripts automate this. The key is kept in a Windows protected path
outside the Git repository, and is sent to a volatile file under `/run` when the volume is opened. The VM's key file is removed right after `cryptsetup
open`, and automatic opening through `/etc/crypttab` and a permanent key inside the VM are prohibited.
The volume is locked by default, and `nosuid,nodev,noexec` is enforced even when it is mounted.

The checks cover external-key open and removal, reopening after locking, and storing and reading back a synthetic file inside the encrypted volume.
For direct delivery of a synthetic file, they also check the fingerprint and size on both sides and the read-only permission at the destination.
The transfer key is kept only on a volatile path, and is removed after the work together with the restricted connection permission.
The safety check results are synthetic-only and do not grant permission for real collection.

Records of the configuration, connection, and restart of individual machines are kept only in `data/`, which is excluded from Git.
This document describes the reusable design and the control criteria.

A typical order of use is shown below. The operator creates a protected directory outside Git first, then runs the commands explicitly.
They do not mean approval of real package collection.

```powershell
./scripts/isolation/Manage-AnalysisVm.ps1 -Action Create
./scripts/isolation/Manage-AnalysisVm.ps1 -Action NewKey `
  -KeyPath C:\protected-external-path\hyena-quarantine.key
./scripts/isolation/Manage-AnalysisVm.ps1 -Action Provision `
  -KeyPath C:\protected-external-path\hyena-quarantine.key `
  -ManagementCidr 192.0.2.0/24 `
  -ManagementHost 192.0.2.1
./scripts/isolation/Manage-AnalysisVm.ps1 -Action Unlock `
  -KeyPath C:\protected-external-path\hyena-quarantine.key
./scripts/isolation/Manage-AnalysisVm.ps1 -Action Attest
./scripts/isolation/Manage-AnalysisVm.ps1 -Action Lock
```

For `ManagementCidr`, enter only the actual CIDR of the Multipass management network, not the example address. Provisioning proceeds only when the
exact internal confirmation string, the existing `cryptsetup` and `ufw`, and the absence of shared mounts are all confirmed.
It does not overwrite the key file or create it inside Git, and does not reformat a volume that already exists.
`Create` does not clone the DAST VM or a snapshot that contains an existing key; by default it creates a new `hyena-analysis-external-key` VM from the official Ubuntu 24.04
image and then stops it. `Provision` stops the VM when it finishes,
and `Unlock` leaves the VM running for the attestation and synthetic work. When the work ends, `Lock` stops both the volume and the VM.

### Readiness gate and synthetic E2E

`analysis_vm_readiness.sh` checks Linux / not WSL / not a container, the absence of shared mounts and the Docker socket,
the disabled Docker-family services, UFW default deny in both directions, the LUKS2 mapper, the mount flags, `0700
root:root`, and the absence of a permanent key in the VM, and only then prints JSON that contains no secrets.
`scripts/analysis_vm_readiness.py` verifies this JSON again, fail-closed. The attestation's
`actual_data_allowed` must be `false`, and this gate does not grant permission for real collection.

`scripts/run_synthetic_isolated_e2e.py` requires a valid attestation and feeds a synthetic zip into the in-memory mock
Collector boundary. After verifying SHA-256 content-addressed storage and the DAST inbox transfer, it runs
Preparer → SAST → DAST eligibility/safety gate → synthetic observation without execution → LLM raw/post-processed →
Reporter → Dashboard input, and records per-stage timings under `data/`. It uses no live DNS or
HTTP and executes no real package. The CLI refuses to run outside the dedicated Linux VM, on WSL, or in a container.
The automated tests verify the same public API path in a synthetic temporary directory. A passing result is
still `actual_data_allowed:false` and does not mean permission for real package collection.

## Boundary for migrating existing data

Data that already exists on Windows is not copied to a VM from ordinary WSL2 or a running Windows.
If a dedicated VM cannot yet be created, the actual migration is not started. On an offline dedicated Linux,
mount the source read-only and an encrypted destination on a different physical disk from the source as ext4/xfs,
remove the network and all host shares, and then begin by reviewing the metadata-only plan from `scripts/quarantine_migration.py`.

Execution requires a complete attestation, an empty destination, separate source and destination devices, and an explicit confirmation string.
The destination consists of SHA-256 content-addressed blobs and a private manifest.
The Windows source is not deleted until verification is complete and a separate disposal approval is given.
