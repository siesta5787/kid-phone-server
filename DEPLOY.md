# Deploying

## Recommended: on a Box

A [Box](https://github.com/siesta5787/pi2zeroserver) is a ready-made system image for a Raspberry Pi Zero 2 W that runs one app, puts it on your Tailscale network over HTTPS, and keeps the app, its own system and Tailscale updated (signed updates that roll back by themselves if something goes wrong). No SSH needed at any point.

1. Flash the Box image onto an SD card and follow its setup (a Wi-Fi hotspot called `Box-Setup-…` walks you through it).
2. In the Box's **App** section, paste `github.com/siesta5787/kid-phone-server`. Check that the publisher key fingerprint it shows is **`344a e11a 0a68 15f2 5b14`**, then install.
3. The Box shows the app's first sign-in (username `admin` and a generated password). Open the app at `https://<box-name>.<tailnet>.ts.net/` from a device on your tailnet, sign in, and set your own password and two-factor login.

From then on, **Settings → Software updates** in the app shows the app, the Box's system and Tailscale, and installs their updates. Backups stay on the Box's card (download them now and then to keep a copy elsewhere).

## On a plain Raspberry Pi OS / DietPi install

These steps get Kids Device MDM running on a Raspberry Pi Zero 2 W without a Box. Only 64-bit (aarch64) is supported. The app can't update itself or the OS this way: re-run the installer to update it, and keep the OS updated with the usual tools.

### 1. Install

SSH into the Pi, then run:

```
curl -sSL https://raw.githubusercontent.com/siesta5787/kid-phone-server/master/deploy/install.sh | sudo bash
```

This downloads the latest release binary, sets it up as a background service that starts on boot, and prints an admin username/password at the end — **save that password**, you'll need it to log in the first time (and you'll be asked to change it immediately after).

The app only listens on the Pi itself (`127.0.0.1:3100`) by default — that's intentional for security.

### 2. Make it reachable

For plain tailnet access, visit `http://<pi-tailscale-ip>:3100` from any device on your tailnet - no further setup needed.

For an HTTPS URL (required if you want the admin site to be installable as a PWA - plain HTTP doesn't qualify), use `tailscale serve`, **not** `tailscale funnel` (funnel makes it public on the internet, which you don't want for a parental-control panel):

```
sudo tailscale serve --bg --https=443 http://127.0.0.1:3100
```

This gives you `https://<hostname>.<tailnet>.ts.net`, reachable only from your own tailnet. If this Pi already serves something else on port 443 (e.g. `board-game-tracker`), use a different port instead, e.g. `--https=8443`.

### Updating

Re-run the installer from step 1. It downloads the latest release and restarts the app, without touching your `.env` or database.

### Useful commands on the Pi

- Check it's running: `systemctl status kid-phone-server`
- View logs: `journalctl -u kid-phone-server -f`
- Restart it: `sudo systemctl restart kid-phone-server`

### Backups

Built in - see the **Backups** page under Settings in the admin UI. Create a backup on demand, set a schedule for automatic ones, and (on a plain Pi install) optionally mirror them live to an external drive plugged into the Pi. The database itself lives at `/opt/kid-phone-server/data/kidphone.db` if you ever need it directly.

## Optional: Kids MDM IM (Signal) push notifications via MollySocket

If a kid's phone uses [Kids MDM IM](https://github.com/siesta5787/kids-mdm-im) (or [Molly](https://molly.im/)), both de-Googled Signal apps, and you want it to receive push notifications without Google/FCM, it needs a [MollySocket](https://github.com/mollyim/mollysocket) server to relay them over [UnifiedPush](https://unifiedpush.org/). This is a separate, independently-maintained project (AGPLv3) - not something this repo forks or embeds, just an optional sibling service you can run on the same Pi. See the chat that led to this for the reasoning: it's not published as a library, and merging its Signal-protocol code into this server's own binary would mean permanently hand-maintaining someone else's security-sensitive networking code.

**Prerequisite**: enable "Push notifications for other apps" in the kid's launcher app itself (Settings, on the phone) first - MollySocket needs a UnifiedPush distributor already running on that phone to hand a push endpoint to, and the launcher can be that distributor without installing a second app.

1. Install it the same way as the main server:

    ```
    curl -sSL https://raw.githubusercontent.com/siesta5787/kid-phone-server/master/deploy/install_mollysocket.sh | sudo bash
    ```

   This sets up its own systemd service (`mollysocket`), listening on `127.0.0.1:8020` only, same "local by default" posture as the main server.

2. Give it an HTTPS URL, same pattern as step 2 above but on a different port (kid-phone-server's admin site is already on 443):

    ```
    sudo tailscale serve --bg --https=8443 http://127.0.0.1:8020
    ```

3. Easiest: on this server, open the device's page → **Messenger settings**, enter `https://<hostname>.<tailnet>.ts.net:8443` as the MollySocket address and save. The phone switches to UnifiedPush on its own (launcher v0.59.0 and Kids MDM IM v0.15 or newer).

   Or on the kid's phone, in **Kids MDM IM**: pick **UnifiedPush** on the first-run "How should new messages arrive?" screen, or later go to Settings → Parental controls → Message delivery → Change. Enter `https://<hostname>.<tailnet>.ts.net:8443` and tap Continue. The same screen then shows "UnifiedPush: working" once MollySocket has registered; until then the app stays connected on its own. No QR code is needed.

   (Plain Molly instead: Settings → Notifications → delivery method **UnifiedPush** → "MollySocket server" → enter the same address → scan the QR code it shows.)

**Updating**: re-run the same install command - it re-downloads the latest binary and restarts the service without touching your config or the accounts already registered.

Its own database lives at `/opt/mollysocket/data/db.sqlite` if you ever need it directly - separate from kid-phone-server's own database, and not covered by this app's built-in Backups page.
