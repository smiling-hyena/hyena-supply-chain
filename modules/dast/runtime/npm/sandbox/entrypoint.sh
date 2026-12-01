#!/bin/sh
# Wraps npm install so the orchestrator (run.sh) has a window to `docker exec`
# into the container for fs-diff before it's torn down. Needed because `docker
# diff`/`docker export` don't see any changes made inside a gVisor (runsc)
# sandbox -- gVisor keeps its own filesystem view and never writes it back to
# a host-visible layer, regardless of --overlay2/--file-access settings.
touch /tmp/.dast-start
(id > /tmp/.dast-id-output 2>/dev/null) || true
(uname -a > /tmp/.dast-uname-output 2>/dev/null) || true
(cat /etc/hosts > /tmp/.dast-hosts-output 2>/dev/null) || true
export DAST_APP_ROOT="${DAST_APP_ROOT:-/app}"

# Canary credentials: a fake-but-real-shaped AWS key, planted before install
# so it's present for lifecycle scripts AND the later require-probe/bin
# execution. /home/dev is a fresh per-run tmpfs (run.sh's docker create), not
# baked into the image like PyPI's sandbox/Dockerfile does it -- has to be
# written here instead. A package that reads it (already flagged as a
# sensitive path -- see analysis/extractor's sensitivePathPatterns) and tries
# to exfiltrate it produces a much stronger signal than "read a sensitive
# path" alone: the sinkhole (this key never reaches real AWS) captures the
# request, and signals_network.go's existing "aws_credentials" exfil pattern
# already matches the field names with no new detection code needed. Never a
# real credential -- fixed value, sandbox-local, discarded with the container.
mkdir -p "$HOME/.aws"
printf '[default]\naws_access_key_id = AKIADASTCANARY0000AB\naws_secret_access_key = dASTCanary/DoNotUse+7f3a9c2e1b4d6f8a0c2e4f6a8b0c2e4f6a8b0c2e\nregion = us-east-1\n' > "$HOME/.aws/credentials"
chmod 600 "$HOME/.aws/credentials"
# `npm install <spec>` from the registry is absent. DAST accepts only a
# collector/preparer-verified local npm tarball.
#
# Two ways to install it. With a registry front (HYENA_NPM_REGISTRY), npm
# installs the tarball and its dependencies through the analysis plane's relay,
# which serves only an allowlisted dependency closure. Without one -- or when that
# install cannot get a dependency -- the package is extracted directly and only
# its three install lifecycle phases run; absent dependencies remain absent and
# any resulting failure is captured honestly.
# The host-side stage log records one "install" step covering everything that
# happens in here, so a mirrored run puts the dependencies' installation and the
# target's own lifecycle hooks in the same bucket -- and the dependencies are the
# larger half. These marks split it from the inside. `date` resolution is only
# seconds and this whole phase often takes one, so the timestamp comes from node,
# which is always present in this image and gives milliseconds.
PHASE_LOG=/tmp/.dast-phases.jsonl
: > "$PHASE_LOG"
phase_mark() {
  printf '{"phase":"%s","edge":"%s","time":"%s"}\n' "$1" "$2" \
    "$(node -e 'process.stdout.write(new Date().toISOString())' 2>/dev/null)" >> "$PHASE_LOG"
}
# Dependencies first, when a mirror was mounted. npm installs a package tree
# before running the target's lifecycle, and a payload delivered through a
# dependency needs both halves of that: the code present when the target
# requires it, and the dependency's own install phases actually run. Each
# tarball is unpacked the same way the target is -- no registry, no resolution,
# no network. A dependency that fails is reported and does not stop the run:
# the target is still the subject.
install_mirror_tarball() {
  mirror_archive="$1"
  mirror_stage="$(mktemp -d)"
  if ! tar -xzf "$mirror_archive" -C "$mirror_stage" || [ ! -f "$mirror_stage/package/package.json" ]; then
    echo "hyena-dast: mirror entry is not a valid npm tarball: $mirror_archive" >&2
    return 1
  fi
  dep_name="$(node -e 'const fs=require("fs"); const p=JSON.parse(fs.readFileSync(process.argv[1],"utf8")); const n=p.name; if(typeof n!=="string" || !/^(?:@[A-Za-z0-9_-]+\/)?[A-Za-z0-9_-][A-Za-z0-9_.-]*$/.test(n)) process.exit(2); process.stdout.write(n)' "$mirror_stage/package/package.json")" || return 1
  case "$dep_name" in
    ""|/*|*..*|*[!A-Za-z0-9_@./-]*)
      echo "hyena-dast: unsafe mirror package name" >&2
      return 1
      ;;
  esac
  dep_dir="$DAST_APP_ROOT/node_modules/$dep_name"
  mkdir -p "$(dirname "$dep_dir")"
  cp -R "$mirror_stage/package" "$dep_dir"
  for mirror_phase in preinstall install postinstall; do
    dep_script="$(node -e 'const p=require(process.argv[1]); process.stdout.write(String(p.scripts&&p.scripts[process.argv[2]]||""))' "$dep_dir/package.json" "$mirror_phase")"
    if [ -n "$dep_script" ]; then
      (cd "$dep_dir" && env \
        "PATH=$dep_dir/node_modules/.bin:$PATH" \
        "npm_package_name=$dep_name" \
        "npm_lifecycle_event=$mirror_phase" \
        "npm_lifecycle_script=$dep_script" \
        /bin/sh -c "$dep_script") || echo "hyena-dast: mirror dependency $dep_name failed at $mirror_phase" >&2
    fi
  done
  echo "hyena-dast: mirror installed $dep_name"
}

if [ -d /mirror ]; then
  phase_mark mirror_install start
  mkdir -p "$DAST_APP_ROOT/node_modules"
  for mirror_tarball in /mirror/*.tgz; do
    [ -e "$mirror_tarball" ] || continue
    install_mirror_tarball "$mirror_tarball" || true
  done
  phase_mark mirror_install end
fi

archive="${1:-}"
exit_code=0
# How this run installed, for the host to read back (run.sh copies it to
# install-mode.json): "registry" through the front, "offline" without it, or
# "registry_fallback" when the registry install failed short of the package's own
# scripts and the offline install ran instead.
install_mode=offline
npm_exit=""
npm_code=""
npm_path=""
case "$archive" in
  /samples/*.tgz)
    staging="$DAST_APP_ROOT/.hyena-local"
    mkdir -p "$staging" "$DAST_APP_ROOT/node_modules"
    if ! tar -xzf "$archive" -C "$staging" || [ ! -f "$staging/package/package.json" ]; then
      echo "hyena-dast: invalid local npm tarball" >&2
      exit_code=2
    else
      package_name="$(node -e 'const fs=require("fs"); const p=JSON.parse(fs.readFileSync(process.argv[1],"utf8")); const n=p.name; if(typeof n!=="string" || !/^(?:@[A-Za-z0-9_-]+\/)?[A-Za-z0-9_-][A-Za-z0-9_.-]*$/.test(n)) process.exit(2); process.stdout.write(n)' "$staging/package/package.json")"
      case "$package_name" in
        ""|/*|*..*|*[!A-Za-z0-9_@./-]*)
          echo "hyena-dast: unsafe or missing npm package name" >&2
          exit_code=2
          ;;
        *)
          # With a registry front (run.sh passes HYENA_NPM_REGISTRY only when one
          # is up), npm installs the package and its dependency tree and runs every lifecycle script in it. The front
          # serves only what the analysis plane allowlisted; there is no other
          # network. A mirror, when mounted, keeps its own offline path. The cache
          # goes to /tmp (512m; /home/dev is 128m and a large tree fills it), under
          # the .dast- prefix fs-diff leaves out as the harness's own files.
          if [ -n "${HYENA_NPM_REGISTRY:-}" ] && [ ! -d /mirror ]; then
            install_mode=registry
            phase_mark registry_install start
            { npm install --install-links --foreground-scripts --no-audit --no-fund --no-update-notifier --cache=/tmp/.dast-npm-cache --registry="$HYENA_NPM_REGISTRY" "$archive"; echo "$?" > /tmp/.dast-npm-exit; } 2>&1 | tee /tmp/.dast-npm-install.log
            phase_mark registry_install end
            npm_exit=1
            read -r npm_exit < /tmp/.dast-npm-exit 2>/dev/null || true
            if [ "$npm_exit" != 0 ]; then
              while IFS= read -r npm_line; do
                case "$npm_line" in
                  # The last ones: npm's own error block ends the log, after
                  # anything a lifecycle script printed that looks like it.
                  "npm error code "*|"npm ERR! code "*) npm_code="${npm_line##* }" ;;
                  "npm error path "*|"npm ERR! path "*) npm_path="${npm_line##* }" ;;
                esac
              done < /tmp/.dast-npm-install.log
              if [ "$npm_path" = "$DAST_APP_ROOT/node_modules/$package_name" ]; then
                # The package's own script failed: that is the package acting.
                exit_code="$npm_exit"
              else
                # npm could not get or build a dependency, and rolled the whole
                # tree back before the package's own scripts ran (npm starts with the
                # deepest packages first). The package alone is still worth
                # watching, so the offline install runs; the failure stays on
                # record in install-mode.json and above this line in the log.
                install_mode=registry_fallback
                echo "hyena-dast: registry install failed (${npm_code:-unknown}${npm_path:+ at $npm_path}); installing the package alone"
              fi
            fi
          fi
          if [ "$install_mode" != registry ]; then
          destination="$DAST_APP_ROOT/node_modules/$package_name"
          mkdir -p "$(dirname "$destination")"
          cp -R "$staging/package" "$destination"
          # Reproduce only the root dependency index expected by the probe.
          # No registry resolution, dependency installation, or npm invocation.
          node -e 'const fs=require("fs"); fs.writeFileSync(process.env.DAST_APP_ROOT+"/package.json",JSON.stringify({private:true,dependencies:{[process.argv[1]]:"file:"+process.argv[2]}}))' "$package_name" "$destination" || exit 2
          phase_mark target_lifecycle start
          for phase in preinstall install postinstall; do
            lifecycle_script="$(node -e 'const p=require(process.argv[1]); process.stdout.write(String(p.scripts&&p.scripts[process.argv[2]]||""))' "$destination/package.json" "$phase")"
            if [ -n "$lifecycle_script" ]; then
              (cd "$destination" && env \
                "PATH=$destination/node_modules/.bin:$PATH" \
                "npm_package_name=$package_name" \
                "npm_lifecycle_event=$phase" \
                "npm_lifecycle_script=$lifecycle_script" \
                /bin/sh -c "$lifecycle_script") || { exit_code=$?; break; }
            fi
          done
          phase_mark target_lifecycle end
          fi
          ;;
      esac
    fi
    ;;
  *)
    echo "hyena-dast: registry package specs and non-tar inputs are disabled" >&2
    exit_code=2
    ;;
esac
printf '{"mode":"%s","npm_exit_code":"%s","npm_error_code":"%s","npm_error_path":"%s"}\n' \
  "$install_mode" "$npm_exit" "$npm_code" "$npm_path" > /tmp/.dast-install-mode.json

echo "$exit_code" > /tmp/.dast-exit-code
touch /tmp/.dast-done
# PID 1 identifies the harness keepalive without exempting package sleep processes.
# This clock starts at container start, not at install end, so it bounds every
# post-install collector too. A shorter limit used to be comfortable; the require probe now
# sweeps every module in the package (require-probe.js's sweepModules, 150s at
# collectors/require-probe.sh) and a slow install ahead of it could reach 300
# before fs-diff/static-scan ever got their docker exec window.
exec sleep 900
