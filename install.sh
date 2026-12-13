#!/bin/sh
# EchoCall Crew runner: sets up the runner of one computer on a Linux server with Docker
# (or Podman). The app shows the command with the computer and its key filled in:
#
#   curl -fsSL <Crew Cloud>/runner-setup/install.sh | CREW_COMPUTER=pc_... CREW_RUNNER_TOKEN=crr_... sh
#
# It downloads the runner's two files from the same Crew Cloud, builds the image and
# starts it as a container that restarts with the server. The key never appears on a
# command line: it goes to the container through a private, temporary env file.
# Copyright 2026 EchoCall. Licensed under the Apache License, Version 2.0.
set -eu

CREW_URL="${CREW_URL:-__CREW_URL__}"
# Built here, never pulled: no registry answers for "localhost/", so an auto-updater such
# as Watchtower cannot swap the runner (which holds its key) for someone else's image.
IMAGE="localhost/echocall-crew-runner"

say() { printf '%s\n' "$*"; }
die() { printf 'Error: %s\n' "$*" >&2; exit 1; }

token="${CREW_RUNNER_TOKEN:-}"
computer="${CREW_COMPUTER:-}"
[ "${#token}" -eq 47 ] && [ "${token#crr_}" != "$token" ] || die "CREW_RUNNER_TOKEN is missing or incomplete. Copy the command from the app again."
case "$token" in *[!A-Za-z0-9_-]*) die "CREW_RUNNER_TOKEN contains characters a key never has." ;; esac
[ "${#computer}" -eq 23 ] && [ "${computer#pc_}" != "$computer" ] || die "CREW_COMPUTER is missing or incomplete. Copy the command from the app again."
case "$computer" in *[!A-Za-z0-9_-]*) die "CREW_COMPUTER contains characters an id never has." ;; esac

case "$CREW_URL" in
    http://127.0.0.1* | http://localhost* | http://\[::1\]*)
        die "This Crew Cloud ($CREW_URL) runs on a single computer and cannot be reached from a server." ;;
    https://*) ;;
    *) die "CREW_URL must start with https://" ;;
esac

if command -v docker >/dev/null 2>&1; then
    engine=docker
elif command -v podman >/dev/null 2>&1; then
    engine=podman
else
    die "Docker is not installed. Install Docker Engine first (https://docs.docker.com/engine/install/), then run this command again."
fi
command -v curl >/dev/null 2>&1 || die "curl is not installed."

# Use sudo only if the engine does not answer to this user.
sudo=""
if ! "$engine" info >/dev/null 2>&1; then
    if [ "$(id -u)" -ne 0 ] && command -v sudo >/dev/null 2>&1 && sudo "$engine" info >/dev/null 2>&1; then
        sudo="sudo"
    else
        die "$engine does not answer. Start it (for example: sudo systemctl start $engine) or add this user to the docker group."
    fi
fi

umask 077
dir="$(mktemp -d)"
trap 'rm -rf "$dir"' EXIT
trap 'exit 130' INT TERM

say "Downloading the runner from $CREW_URL ..."
curl -fsSL "$CREW_URL/runner-setup/Dockerfile" -o "$dir/Dockerfile"
curl -fsSL "$CREW_URL/runner-setup/runner.mjs" -o "$dir/runner.mjs"
chmod 644 "$dir/Dockerfile" "$dir/runner.mjs"
chmod 755 "$dir"

say "Building the image (takes a few minutes the first time) ..."
$sudo "$engine" build -t "$IMAGE" "$dir"

name="crew-runner-$computer"
printf 'CREW_RUNNER_TOKEN=%s\n' "$token" >"$dir/env"
# The runner updates itself with files signed by EchoCall; CREW_RUNNER_AUTO_UPDATE=0 switches that off.
[ "${CREW_RUNNER_AUTO_UPDATE:-1}" = "0" ] && printf 'CREW_RUNNER_AUTO_UPDATE=0\n' >>"$dir/env"
$sudo "$engine" rm -f "$name" >/dev/null 2>&1 || true
# A command that starts processes without end stops at the limit, not the server; no command gains rights.
$sudo "$engine" run -d --name "$name" --restart unless-stopped \
    --pids-limit 2048 --security-opt no-new-privileges \
    --label "de.echocall.crew.computer=$computer" \
    --label com.centurylinklabs.watchtower.enable=false \
    -e "CREW_URL=$CREW_URL" --env-file "$dir/env" \
    -v "crew-work-$computer:/work" "$IMAGE" >/dev/null
rm -f "$dir/env"

sleep 3
state="$($sudo "$engine" inspect -f '{{.State.Status}}' "$name" 2>/dev/null || echo unknown)"
if [ "$state" = "running" ]; then
    say "The runner is running as container $name. The app shows this computer as connected in a few seconds."
    say "Log: ${sudo:+sudo }$engine logs -f $name"
    if [ "$engine" = podman ]; then
        say "Podman: so it starts again after a reboot, run once: sudo systemctl enable --now podman-restart.service"
    fi
else
    say "The container did not stay up (state: $state). Its log:"
    $sudo "$engine" logs "$name" 2>&1 | tail -n 20
    exit 1
fi
