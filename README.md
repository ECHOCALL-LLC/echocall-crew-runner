# EchoCall Crew runner

The runner gives the bots of one EchoCall Crew workspace a computer of their own. It runs on your machine or server, dials out to Crew Cloud over HTTPS and fetches jobs (commands, reading and writing files). No port is opened on your side.

Licensed under the Apache License 2.0. Crew Cloud, the service behind the app, is not part of this package.

## On this PC, from the desktop app (easiest)

In the desktop app, open **Rechner**, add a computer and choose **Dieser PC**. The app finds Docker (or Podman), helps install or start it, builds the image from the files it ships with and starts the container with the computer's key. The key goes to the container engine through its environment, never on a command line. The container is named `crew-runner-<computer id>` and keeps its files in the volume `crew-work-<computer id>`; removing the computer in the app removes the container, the volume stays.

## On another computer or a server, with one command

For Linux or macOS with Docker, the app shows a command like this, with the computer and its key filled in:

```sh
curl -fsSL <Crew Cloud URL>/runner-setup/install.sh | CREW_COMPUTER=pc_... CREW_RUNNER_TOKEN=crr_... sh
```

`install.sh` (in this folder) downloads `Dockerfile` and `runner.mjs` from the same Crew Cloud, builds the image and starts the container so it survives restarts. It uses `sudo` only if Docker does not answer to your user, and hands the key to the container through a private temporary env file.

## Start with Docker by hand

In the app, open **Rechner**, add a computer and copy its token. Then:

```sh
docker build -t localhost/echocall-crew-runner runner
docker run -d --name crew-runner --restart unless-stopped \
  --pids-limit 2048 --security-opt no-new-privileges \
  --label com.centurylinklabs.watchtower.enable=false \
  -e CREW_URL=<Crew Cloud URL> -e CREW_RUNNER_TOKEN=<token> \
  -v crew-work:/work localhost/echocall-crew-runner
```

The image is built on your machine and never pulled. Its name starts with `localhost/`, which no registry answers for, and the label keeps Watchtower away. An auto-updater therefore cannot replace the runner, which holds the computer's key, with an image someone else published. The runner updates only itself, and only with a file signed by EchoCall (see Updates).

The bots work in `/work` as the user `crew`; the folder survives restarts in the `crew-work` volume. Node 22, Python 3, git, curl and build tools are installed. Commands cannot read the runner's token.

In the container `tini` runs first and starts the runner: it collects the programs commands leave behind when they end, so they do not pile up. `--pids-limit 2048` stops a command that starts processes without end at the limit instead of taking the machine down (the browser with a page open uses about a tenth of it), and `no-new-privileges` keeps any command from gaining rights. The app and `install.sh` start the container this way; a container set up before runner 0.5.0 gets the newer runner by itself, the limit and `tini` only when it is set up again.

## Start without Docker (testing only)

```sh
node runner/runner.mjs --url <Crew Cloud URL> --token <token>
```

The bots then work directly on this machine, in the folder `crew-work` next to where you start it, as your user. Use this only to try things out.

## Settings

| Variable | Meaning |
| --- | --- |
| `CREW_URL` | Address of Crew Cloud |
| `CREW_RUNNER_TOKEN` | Token of this computer, from the app (shown once) |
| `CREW_WORKDIR` | Working folder (Docker: `/work`) |
| `CREW_RUN_AS` | User the commands run as (Docker: `crew`) |
| `CREW_SHELL` | Shell for commands (default bash, on Windows Git Bash or cmd) |
| `CREW_RUNNER_AUTO_UPDATE` | `0` switches updates off (as does `--no-auto-update`) |
| `CREW_UPDATE_DIR` | Where a checked update is kept (Docker: `/var/lib/crew-runner`, otherwise `~/.echocall-crew-runner`) |

A computer that is removed in the app, or gets a new token, stops its runner with a clear message. In a container the runner then stays idle instead of exiting, so the restart policy does not start it again and again; replace or remove the container.

## What a command leaves behind

From version 0.5.0 nothing a command or the browser started outlives its job or the runner:

- Commands get no input. One that asks something gets an end of input at once instead of waiting until its time is up.
- A command that runs out of time ends with everything it started: its process group, on Windows its process tree. With Git Bash on Windows the runner also ends what Git Bash keeps in the command's group, because a program started behind Git Bash's fork is out of reach of the Windows process tree.
- Programs a command leaves running in the background that still hold its output open are stopped two seconds after the command ended, with a note in the output. To keep a program running, start it with its own log: `nohup <command> > <file>.log 2>&1 &`.
- While a command runs, the runner asks Crew Cloud every five seconds whether anyone still waits for it. When the job ran out of time there, the computer was removed or Crew Cloud restarted, the command is stopped.
- The browser is driven through a pipe, not a port: no other program on the machine can reach it, and it ends by itself when the runner ends, however the runner ends.
- When the runner stops (Ctrl+C, a closed terminal, `docker stop`, a removed computer), it stops every running command and the browser first.

## Updates

From version 0.4.0 the runner keeps itself up to date. Crew Cloud names its newest runner in every answer. When that one is newer, the runner downloads `runner.mjs` and `runner.mjs.sig` from the same Crew Cloud and takes the file only if

- the signature (minisign, Ed25519) is valid for the key in `UPDATE_KEY`, the key that also signs the updates of the EchoCall Crew app,
- the signed comment names `runner.mjs`, and
- the file's version is newer than its own. It never goes back to an older one.

It then switches in the same process, between jobs and only while its browser is closed (the browser closes itself after 15 minutes without use), so no job is cut off and no page someone is steering goes away. The checked file is kept for the next start and checked again before every start: in Docker in `/var/lib/crew-runner`, which only root can read (commands run as `crew` can neither read nor change it), without Docker in `~/.echocall-crew-runner`. A file that no longer matches its signature is removed. If the new version stops three times before it has run for two minutes, or does not load at all, the runner stays on its own version and tries that update again after six hours at the earliest.

To switch updates off, set `CREW_RUNNER_AUTO_UPDATE=0` (with `install.sh`, put it in front of `sh`; it is passed on to the container) or start the runner with `--no-auto-update`. A runner older than 0.4.0 does not update itself: set the computer up again once.

`runner.mjs.sig` is made with `tauri signer sign` over the file with LF line ends, as Crew Cloud serves it.

## Vault entries

From version 0.2.0 the runner takes entries of the team's vault ("Tresor") for a single command: Crew Cloud sends the values a bot named, the runner sets them as environment variables of that one command and nowhere else. It refuses names the shell or the runner need (`PATH`, `HOME`, anything starting with `CREW_` and a few more), and its own token never reaches a command. Crew Cloud blacks out every vault value in what comes back, as `[TRESOR:NAME]`. An older runner gets no values; set the computer up again to update it.
