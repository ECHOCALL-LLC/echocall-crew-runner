# EchoCall Crew runner: a computer for the bots of one Crew workspace.
# Licensed under the Apache License, Version 2.0.
FROM node:22-bookworm-slim

RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      git curl ca-certificates openssl python3 python3-pip python3-venv build-essential \
      jq zip unzip less procps openssh-client tini \
      chromium fonts-liberation fonts-dejavu-core fonts-noto-cjk fonts-noto-color-emoji fonts-crosextra-carlito fonts-crosextra-caladea \
      ffmpeg sox imagemagick ghostscript poppler-utils pandoc file xlsx2csv \
      tesseract-ocr tesseract-ocr-deu tesseract-ocr-eng \
      libreoffice-calc-nogui libreoffice-writer-nogui libreoffice-impress-nogui \
      python3-openpyxl python3-pandas python3-docx python3-pil python3-matplotlib python3-reportlab python3-pypdf \
 && pip install --no-cache-dir --break-system-packages --root-user-action=ignore python-pptx==1.0.2 \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --create-home --home-dir /work --shell /bin/bash crew \
 && useradd --system --uid 61000 --gid crew --home-dir /work/.crew-browser --no-create-home --shell /usr/sbin/nologin crew-browser \
 && echo 'export PATH="/work/.npm-global/bin:/work/.local/bin:$PATH"' > /etc/profile.d/crew-path.sh

COPY runner.mjs /opt/crew/runner.mjs

# The runner itself runs as root so commands (as crew) cannot read its token;
# the bots work in /work, which survives restarts in the crew-work volume.
# Commands run in a login shell, which resets PATH from /etc/profile: crew-path.sh above
# puts the folders of `npm i -g` and `pip install --user` back on it.
ENV CREW_WORKDIR=/work \
    CREW_RUN_AS=crew \
    CREW_IN_DOCKER=1 \
    NPM_CONFIG_PREFIX=/work/.npm-global \
    PATH=/work/.npm-global/bin:/work/.local/bin:$PATH

VOLUME /work
# tini as the first process collects the programs commands leave behind when they end, so they do not
# pile up against the container's process limit; it passes a stop on to the runner.
ENTRYPOINT ["/usr/bin/tini", "--"]
CMD ["node", "/opt/crew/runner.mjs"]
