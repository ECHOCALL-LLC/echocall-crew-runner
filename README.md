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
  --label com.centurylinklabs.watchtower.enable=false \
  -e CREW_URL=<Crew Cloud URL> -e CREW_RUNNER_TOKEN=<token> \
  -v crew-work:/work localhost/echocall-crew-runner
```

The image is built on your machine and never pulled. Its name starts with `localhost/`, which no registry answers for, and the label keeps Watchtower away. An auto-updater therefore cannot replace the runner, which holds the computer's key, with an image someone else published.

The bots work in `/work` as the user `crew`; the folder survives restarts in the `crew-work` volume. Node 22, Python 3, git, curl and build tools are installed. Commands cannot read the runner's token.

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

A computer that is removed in the app, or gets a new token, stops its runner with a clear message. In a container the runner then stays idle instead of exiting, so the restart policy does not start it again and again; replace or remove the container.

## Vault entries

From version 0.2.0 the runner takes entries of the team's vault ("Tresor") for a single command: Crew Cloud sends the values a bot named, the runner sets them as environment variables of that one command and nowhere else. It refuses names the shell or the runner need (`PATH`, `HOME`, anything starting with `CREW_` and a few more), and its own token never reaches a command. Crew Cloud blacks out every vault value in what comes back, as `[TRESOR:NAME]`. An older runner gets no values; set the computer up again to update it.
