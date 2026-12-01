# Docker Desktop runner

This project's local execution model runs one Linux runner container in Docker Desktop and runs another Docker daemon inside the runner: a Docker-in-Docker setup.

```text
Docker Desktop
└─ dast-runner (Linux, privileged)
   └─ nested Docker daemon
      └─ gVisor(runsc)
         ├─ npm analyzer
         └─ PyPI analyzer
```

The runner container needs `privileged` permission to run gVisor, so this setup suits development and demos. To analyze malicious packages in a real production environment, use a separate Linux VM or a remote runner.

gVisor is installed in the runner image, and the analysis containers run in the inner Docker daemon with `--runtime=runsc` or `--runtime=runsc-trace`.

Hyena's continuous DAST does not use this runner. It runs on a dedicated Linux VM with host Docker + gVisor
(no Docker-in-Docker), and the analysis plane sends commands over ssh.
