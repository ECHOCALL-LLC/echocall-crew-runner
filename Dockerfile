# EchoCall Crew runner: a computer for the bots of one Crew workspace.
# Licensed under the Apache License, Version 2.0.
FROM node:22-bookworm-slim

RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      git curl ca-certificates openssl python3 python3-pip python3-venv build-essential \
      jq zip unzip less procps openssh-client tini \
      chromium chromium-l10n fonts-liberation fonts-dejavu-core fonts-noto-cjk fonts-noto-color-emoji fonts-crosextra-carlito fonts-crosextra-caladea \
      ffmpeg sox imagemagick ghostscript poppler-utils pandoc file xlsx2csv \
      tesseract-ocr tesseract-ocr-deu tesseract-ocr-eng \
      libreoffice-calc libreoffice-writer libreoffice-impress libreoffice-gtk3 libreoffice-l10n-de \
      xvfb xauth x11-utils xdotool xclip openbox tint2 hsetroot dbus-x11 locales fonts-inter \
      python3-openpyxl python3-pandas python3-docx python3-pil python3-matplotlib python3-reportlab python3-pypdf \
 && pip install --no-cache-dir --break-system-packages --root-user-action=ignore python-pptx==1.0.2 \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --create-home --home-dir /work --shell /bin/bash crew \
 && useradd --system --uid 61000 --gid crew --home-dir /work/.crew-browser --no-create-home --shell /usr/sbin/nologin crew-browser \
 && useradd --system --uid 61001 --gid crew --home-dir /nonexistent --no-create-home --shell /usr/sbin/nologin crew-desk \
 && sed -i 's/^# \(de_DE.UTF-8\|en_US.UTF-8\)/\1/' /etc/locale.gen && locale-gen \
 && convert -size 1280x800 -define gradient:angle=155 gradient:'#2b3a4a-#10161d' /usr/share/crew-wallpaper.png \
 && printf 'export PATH="/work/.npm-global/bin:/work/.local/bin:$PATH"\numask 002\n' > /etc/profile.d/crew-path.sh

# The desktop: people and bots see and use the same screen, and a person may type a password there.
# So nothing on it runs a program of anyone's choosing, and nothing shows what the vault filled in:
# the browser has no developer tools, no pages of its own that list files or settings, and no file
# dialogs (its files are its logins); LibreOffice runs no macros and takes no extensions.
RUN mkdir -p /etc/chromium/policies/managed /etc/libreoffice/registry /usr/share/themes/Crew/openbox-3 \
 && printf '%s\n' 'border.width: 1' 'padding.width: 10' 'padding.height: 7' 'window.client.padding.width: 0' 'window.active.border.color: #10161d' 'window.inactive.border.color: #10161d' 'window.active.title.bg: flat solid' 'window.active.title.bg.color: #1b242e' 'window.inactive.title.bg: flat solid' 'window.inactive.title.bg.color: #27323e' 'window.active.label.bg: parentrelative' 'window.inactive.label.bg: parentrelative' 'window.active.label.text.color: #ffffff' 'window.inactive.label.text.color: #aab4be' 'window.active.button.*.bg: flat solid' 'window.active.button.*.bg.color: #1b242e' 'window.active.button.*.image.color: #ffffff' 'window.inactive.button.*.bg: flat solid' 'window.inactive.button.*.bg.color: #27323e' 'window.inactive.button.*.image.color: #aab4be' 'window.handle.width: 0' 'window.label.text.justify: center' > /usr/share/themes/Crew/openbox-3/themerc \
 && printf '%s' '{"CommandLineFlagSecurityWarningsEnabled":false,"BrowserSignin":0,"SyncDisabled":true,"PasswordManagerEnabled":false,"AutofillAddressEnabled":false,"AutofillCreditCardEnabled":false,"ExtensionInstallBlocklist":["*"],"URLBlocklist":["devtools://*","file://*","view-source:*","javascript://*","data:*","chrome://*","chrome-extension://*","filesystem:*"],"URLAllowlist":["chrome://newtab","chrome://new-tab-page","chrome://new-tab-page-third-party"],"AllowFileSelectionDialogs":false,"PrintingEnabled":false,"IncognitoModeAvailability":1,"BrowserAddPersonEnabled":false,"BrowserGuestModeEnabled":false,"PromotionalTabsEnabled":false,"MetricsReportingEnabled":false,"DefaultBrowserSettingEnabled":false,"TaskManagerEndProcessEnabled":false}' > /etc/chromium/policies/managed/crew.json \
 && printf '%s' '<?xml version="1.0"?><oor:data xmlns:oor="http://openoffice.org/2001/registry" xmlns:xs="http://www.w3.org/2001/XMLSchema"><dependency file="main"/><oor:component-data oor:name="Common" oor:package="org.openoffice.Office"><node oor:name="Security"><node oor:name="Scripting"><prop oor:name="DisableMacrosExecution" oor:finalized="true"><value>true</value></prop><prop oor:name="MacroSecurityLevel" oor:finalized="true"><value>3</value></prop></node></node><node oor:name="Misc"><prop oor:name="FirstRun"><value>false</value></prop><prop oor:name="ShowTipOfTheDay"><value>false</value></prop></node></oor:component-data><oor:component-data oor:name="ExtensionManager" oor:package="org.openoffice.Office"><node oor:name="ExtensionSecurity"><prop oor:name="DisableExtensionInstallation" oor:finalized="true"><value>true</value></prop></node></oor:component-data></oor:data>' > /etc/libreoffice/registry/crew.xcd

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
