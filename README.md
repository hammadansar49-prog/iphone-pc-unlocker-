# KeyLink

**Unlock your Windows PC with your iPhone — scan a QR code on the lock screen, confirm with Face ID, done.**

KeyLink adds a passwordless sign-in option to the Windows logon and lock screen. It uses the same open standard that browsers use for *"Sign in with a passkey from another device"* (FIDO CTAP 2.2 hybrid transport), so **no app is required on the iPhone**: the built-in Camera recognises the code and opens the native iOS passkey sheet.

> **Status:** v1.0.0. Pairing and lock screen unlock with an iPhone over the native FIDO hybrid transport have been verified end to end on Windows 10 (22H2).

<p align="center">
  <img src="docs/screenshots/app-overview.png" width="640" alt="KeyLink desktop app — overview">
</p>

---

## Contents

- [Screenshots](#screenshots)
- [Features](#features)
- [How it works](#how-it-works)
- [Architecture](#architecture)
- [Security model](#security-model)
- [Requirements](#requirements)
- [Installation](#installation)
- [Usage](#usage)
- [Building from source](#building-from-source)
- [Project structure](#project-structure)
- [Performance](#performance)
- [FAQ](#faq)
- [Troubleshooting](#troubleshooting)
- [Uninstalling](#uninstalling)
- [Roadmap](#roadmap)
- [Contact](#contact)

---

## Screenshots

| Installer | |
|---|---|
| ![Setup — Welcome](docs/screenshots/installer-welcome.png) | ![Setup — Lock screen design](docs/screenshots/installer-theme.png) |
| **Welcome** — standard Windows setup wizard | **Choose your lock screen** — four designs |

| KeyLink app | |
|---|---|
| ![App — Overview](docs/screenshots/app-overview.png) | ![App — Phones](docs/screenshots/app-phones.png) |
| **Overview** — lock screen, phones, account, Bluetooth and Ask-the-owner status | **Phones** — up to 5 named phones, each with Remove |
| ![App — Create password](docs/screenshots/app-create-password.png) | ![App — Lock screen design](docs/screenshots/app-lock-screen.png) |
| **Create a Windows password** — required before pairing | **Lock screen** — switch designs at any time |

| Animated sign-in tile (four designs, three moments each) |
|---|
| ![Animated tile](docs/screenshots/tile-animation.png) |

**Lock screen:** Windows runs the logon screen on a secure desktop that cannot be captured by screenshot tools, so the tile above is rendered by `tools/tiletest.cpp`.

---

## Features

- **Lock screen QR sign-in** — KeyLink is the default tile on the Windows logon and lock screen.
- **No iPhone app** — uses the iPhone's built-in Camera and iCloud Keychain passkeys.
- **Face ID protected** — every unlock requires user verification on the phone.
- **Proximity check** — the phone must be physically near the PC (Bluetooth LE), so a photographed QR code cannot be used remotely.
- **Works on any network** — PC and phone do not need to share a Wi-Fi network.
- **Local verification** — the PC verifies every signature itself; no third-party server can unlock it.
- **Ask the owner (remote unlock)** — someone at the PC sends the owner a photo of a link code; the owner confirms with Face ID from anywhere.
- **Self-healing** — switches Bluetooth and Wi-Fi back on, waits for the network after a restart, restarts a stalled Bluetooth scanner, prefers IPv4, and falls back to Ask the owner when Bluetooth is unavailable.
- **Password fallback** — the normal Windows password/PIN sign-in always remains available under *Sign-in options*.
- **Up to 5 phones** — each with its own passkey, a name you choose and the date it was added; remove any of them.
- **Windows password built in** — accounts without a password get a *Create a Windows password* step before pairing (otherwise Windows signs in by itself at start-up); a *Change password* page updates Windows and KeyLink together.
- **Lock screen designs** — Graphite Vault, Blueprint, Brass Dial or Paper as the sign-in background (chosen in setup or later in the app), with an **animated ring** turning around the QR code; the Windows lock picture is skipped so the QR shows straight away.
- **Default sign-in** — KeyLink is shown first even after a password sign-in (default credential provider policy).
- **Standard Windows installer** — install wizard, Desktop and Start-menu shortcuts, removal from *Settings › Apps*; all settings KeyLink changes are undone on uninstall.
- **Desktop app** — status overview, phones, Windows account and password, Ask the owner on/off, lock screen design, lock the PC, uninstall.

---

## How it works

### One-time setup (pairing)

1. Install KeyLink with `KeyLinkSetup.exe`.
2. Open the KeyLink app and enter the Windows account to sign in with.
3. The app shows a `FIDO:/` QR code. Scan it with the iPhone Camera and choose **Save a passkey**.
4. Face ID confirms. The iPhone creates a new key pair: the **private key stays in the iPhone's Secure Enclave / iCloud Keychain**, and only the **public key** is sent to the PC and stored.

### Every unlock

1. Lock the PC (`Win + L`). The KeyLink tile shows a `FIDO:/` QR code.
2. Scan it with the iPhone Camera. The native passkey sheet appears. No browser opens.
3. Confirm with Face ID.
4. The iPhone announces itself over Bluetooth LE. The PC connects to it through the phone vendor's tunnel service.
5. The PC sends a fresh random challenge. The iPhone signs it with the private key.
6. The PC verifies the signature against the stored public key and signs the user in.

---

## Architecture

### Components

| Component | File(s) | Runs in | Responsibility |
|---|---|---|---|
| **Credential Provider** | `KeyLinkCP.dll` (`src/provider.cpp`) | `LogonUI.exe` (SYSTEM) | Adds the KeyLink tile to the logon/lock screen, renders the QR code, runs the hybrid transaction, verifies the assertion, and hands the credentials to Windows (LSA). |
| **Hybrid transport** | `src/hybrid.h` | DLL and app | FIDO CTAP 2.2 hybrid client: QR payload, BLE advert discovery, Noise handshake, encrypted CTAP messaging. |
| **Tunnel client** | `src/tlsws.h` | DLL and app | Schannel TLS + WebSocket client with a connection pool that pre-connects to the tunnel servers while the QR code is shown. |
| **Installer / App** | `KeyLinkSetup.exe` → installed as `KeyLink.exe` (`src/setup_gui.cpp`) | User session (elevated) | Setup wizard; desktop app for account setup, iPhone pairing (CTAP `makeCredential`), status, lock, and uninstall. |
| **QR encoder** | `src/qrcode.h` | DLL and app | Dependency-free QR generator (numeric, alphanumeric and byte segments; ECC L/M). |
| **Shared utilities** | `src/common.h` | DLL and app | SHA-256, ECDSA P-256 verification, DPAPI, encoding helpers, configuration storage. |
| **Legacy relay** *(optional)* | `relay/worker.js` | Cloudflare Workers | The original web-link flow (Safari page + WebAuthn). No longer required by the hybrid flow. |

### System diagram

```
┌──────────────────────────── Windows PC ────────────────────────────┐
│                                                                     │
│  LogonUI.exe                                                        │
│  ┌───────────────────────────────────────────────┐                  │
│  │ KeyLinkCP.dll  (ICredentialProvider)          │                  │
│  │  • QR tile (FIDO:/…)                          │   HKLM\SOFTWARE\ │
│  │  • BLE advert watcher (WinRT)  ◄──── BLE ─────┼──┐ KeyLink        │
│  │  • Tunnel WebSocket (WinHTTP)  ◄──── TLS ─────┼─┐│ (SYSTEM/Admins)│
│  │  • Noise KNpsk0 + AES-GCM                     │ ││  • public keys │
│  │  • ECDSA P-256 verification ──────────────────┼─┼┼► • account    │
│  │  • KERB_INTERACTIVE_UNLOCK_LOGON → LSA        │ ││  • DPAPI pwd   │
│  └───────────────────────────────────────────────┘ ││               │
│                                                    ││               │
│  KeyLink.exe (desktop app) — pairing, settings ────┘│               │
└─────────────────────────────────────────────────────┼───────────────┘
                                                      │
                     ┌────────────────────────┐       │   Bluetooth LE advert
                     │  Tunnel service        │       │   (proximity proof)
                     │  cable.auth.com (Apple)│       │
                     │  cable.ua5v.com (Google)       │
                     └───────────▲────────────┘       │
                                 │ end-to-end encrypted (Noise)
                     ┌───────────┴────────────────────┴───┐
                     │ iPhone — Camera + iCloud Keychain  │
                     │ passkey (rpId: keylink.app),       │
                     │ Face ID user verification          │
                     └────────────────────────────────────┘
```

### Unlock sequence

```
 PC (Credential Provider)                 iPhone                        Tunnel service
 ────────────────────────                 ──────                        ──────────────
 generate identity key + 16-byte secret
 show QR  FIDO:/{pubkey, secret, …}  ───► Camera scans, passkey sheet
                                          Face ID ✓
 BLE watcher ◄─────────────────────────── encrypted advert (EID: nonce,
 decrypt + HMAC-check EID                  routing id, tunnel domain)
 wss://{domain}/cable/connect/{routing}/{tunnel-id} ◄──────────────────► bridge
 Noise KNpsk0 handshake  ◄═══════════════ end-to-end encrypted ════════► (opaque)
 CTAP getAssertion(rpId, random challenge) ──► sign with private key
 verify ECDSA signature  ◄───────────────────  authenticatorData + signature
 check rpId hash, UP + UV flags
 LSA logon with stored account  ✓
```

### Protocol details

| Layer | Implementation |
|---|---|
| QR payload | CBOR map `{0: compressed P-256 identity key, 1: 16-byte secret, 2: known tunnel domains, 3: timestamp, 4: false, 5: "ga" / "mc"}`, digit-encoded (7 bytes → 17 digits) after the `FIDO:/` prefix. |
| Key derivation | HKDF-SHA256 over the QR secret: EID key (64 B), tunnel ID (16 B), PSK (32 B, salted with the decrypted advert). |
| Proximity | BLE service data (UUID `0xFFF9`/`0xFDE2`): AES-256 block + 4-byte HMAC-SHA256 tag, decrypted with the EID key. |
| Transport | WebSocket (`fido.cable` sub-protocol) to the tunnel domain announced in the advert, over a TLS connection opened in advance (IPv4 preferred, refreshed every 40 s). |
| Handshake | `Noise_KNpsk0_P256_AESGCM_SHA256`. The PC is the initiator, its static key is the QR identity key. |
| Messages | AES-256-GCM, 32-byte padding granularity, CTAP message type prefix. |
| CTAP | `authenticatorMakeCredential` (pairing, ES256, resident key) and `authenticatorGetAssertion` (unlock). |
| Verification | `SHA-256(rpId)` match, User Present + User Verified flags, ECDSA P-256 over `authenticatorData ‖ clientDataHash` (Windows CNG). |
| Windows logon | `KERB_INTERACTIVE_UNLOCK_LOGON` serialization via the Negotiate package (logon and unlock scenarios). |

### Configuration storage

`HKLM\SOFTWARE\KeyLink` (access restricted to **SYSTEM** and **Administrators**):

| Value | Type | Contents |
|---|---|---|
| `User`, `Domain` | `REG_SZ` | Windows account to sign in |
| `Password` | `REG_BINARY` | Password encrypted with DPAPI (machine scope) |
| `Keys` | `REG_MULTI_SZ` | Paired passkey public keys (`x:y` hex, P-256) |
| `KeyFormat` | `REG_DWORD` | `2` = FIDO hybrid keys |

Diagnostic log: `C:\ProgramData\KeyLink\keylink.log`

---

## Security model

| Threat | Mitigation |
|---|---|
| Someone photographs the QR code | The phone must be within Bluetooth range of the PC, and each QR code contains a fresh secret valid for one session (rotated every 3 minutes). |
| Replay of an old response | Every unlock signs a new random 32-byte challenge. |
| Compromised tunnel service | Traffic is end-to-end encrypted (Noise). The PC verifies the passkey signature locally, so the tunnel cannot forge an unlock. |
| Stolen iPhone | Signing requires Face ID / device passcode. |
| Password exposure on disk | Stored with DPAPI in a registry key readable only by SYSTEM and Administrators. |
| KeyLink failure | The standard Windows sign-in options remain available at all times. |

**Note:** if the Windows account has no password, anyone at the PC can still sign in through the normal Windows tile. KeyLink adds a sign-in method; it does not remove existing ones. Set a Windows password for real protection.

---

## Requirements

| | |
|---|---|
| PC | Windows 10 (1809+) or Windows 11, 64-bit |
| Bluetooth | Bluetooth LE adapter, turned on |
| Network | Internet access on the PC (also at the lock screen) |
| Phone | iPhone with iOS 16 or later, passkeys / iCloud Keychain enabled. Android 9+ with Google Password Manager should also work. |
| Build | Visual Studio 2022 Build Tools (Desktop development with C++), Windows 10/11 SDK |

---

## Installation

1. Download or build `KeyLinkSetup.exe`.
2. Run it and approve the administrator prompt.
3. Follow the wizard: **Welcome → Install location → Choose your lock screen → Installing → Finish**.
4. Leave **Launch KeyLink** checked and click **Finish**.

KeyLink is installed to `C:\Program Files\KeyLink` by default, with shortcuts on the Desktop and in the Start menu.

---

## Usage

### First launch

1. **Windows account:** confirm the username and enter the Windows password (not the PIN). If the account has no password, KeyLink asks you to **create one**; it becomes the Windows password.
2. **Pair a phone:** scan the QR code with the iPhone Camera, tap **Save a passkey** and confirm with Face ID. Keep Bluetooth on and the phone near the PC.
3. **Name it** (e.g. "Hammad's iPhone 14 Pro"), then **Add another phone** (up to 5) or **Finish**.

### Unlocking

1. Press `Win + L`, or click **Lock PC now** in the app.
2. Scan the QR code on the KeyLink tile with the iPhone Camera.
3. Confirm with Face ID. The PC unlocks.

### Managing

| Action | Where |
|---|---|
| See status (lock screen, phones, account, Bluetooth, Ask the owner) | KeyLink app → **Overview** |
| Add, name or remove phones (max 5) | KeyLink app → **Phones** |
| Change the Windows password | KeyLink app → **Account** → **Change password** |
| Windows password changed elsewhere | KeyLink app → **Account** → enter it → **Save** |
| Change the lock screen design | KeyLink app → **Lock screen** → **Apply** |
| Turn Ask the owner on/off | KeyLink app → **Ask the owner** |
| Remove KeyLink | KeyLink app → **Uninstall**, or *Settings › Apps › KeyLink* |

### Ask the owner (remote unlock)

1. At the lock screen, tap **Try another way: ask the owner to scan**. The tile shows a link code.
2. Send the owner a photo of it (or scan it with your phone and send the link).
3. The owner opens it on their iPhone, checks the PC name and confirms with Face ID. The PC unlocks.

This needs the owner web page (`docs/r/`) to be published with **GitHub Pages** — see *Setup still pending* below.

---

## Building from source

```powershell
git clone https://github.com/hammadansar49-prog/iphone-pc-unlocker-.git
cd iphone-pc-unlocker-
.\build.bat
```

Output: `out\KeyLinkSetup.exe`, a single-file installer with the credential provider DLL embedded as a resource.

Optional tools:

```powershell
# crypto self-tests (HKDF, AES-GCM, ECDH, Noise, Crypter, QR payload, Bluetooth check)
cl /EHsc /std:c++17 /utf-8 /MT /DUNICODE /D_UNICODE tools\hybtest.cpp /Fe:out\hybtest.exe
out\hybtest.exe
```

```powershell
# regenerate the application icon
powershell -ExecutionPolicy Bypass -File tools\make_icon.ps1
```

> **Tip:** test credential providers in a virtual machine first. A faulty provider can affect the logon screen, although Windows always keeps its built-in sign-in options.

---

## Project structure

```
├── build.bat              Build script (DLL + installer)
├── src/
│   ├── provider.cpp       Credential Provider (lock screen tile, logon serialization)
│   ├── provider.def       DLL exports
│   ├── hybrid.h           FIDO CTAP 2.2 hybrid transport (BLE, Noise, CTAP, CBOR)
│   ├── tlsws.h            Schannel TLS + WebSocket client with pre-connection pool
│   ├── setup_gui.cpp      Installer wizard + KeyLink desktop app
│   ├── themes.h           The four lock screen background designs (GDI+)
│   ├── tile.h             Animated sign-in tile (QR + turning ring)
│   ├── common.h           Crypto, encoding, DPAPI, config helpers
│   ├── qrcode.h           QR code encoder
│   ├── config.h           Version and build settings
│   ├── setup.rc           Resources (embedded DLL, icon)
│   └── keylink.ico        Application icon
├── docs/                  GitHub Pages: Ask-the-owner page (r/), shared JS/CSS, README images
├── tools/
│   ├── hybtest.cpp        Crypto self-tests
│   ├── wstest.cpp         Tunnel connection timing test
│   ├── ntfytest.cpp       Ask-the-owner transport test (ntfy.sh stream)
│   ├── themetest.cpp      Renders the four backgrounds
│   ├── tiletest.cpp       Renders animated tile frames
│   ├── locktest.cpp       Sets a picture through the Windows lock screen API
│   ├── qrtest.cpp         QR encoder scan test
│   └── make_icon.ps1      Icon generator
└── relay/                 Legacy web-link relay (Cloudflare Worker), optional
    ├── worker.js
    └── wrangler.toml
```

---

## Performance

The PC keeps everything it controls off the critical path:

| Optimisation | Effect |
|---|---|
| Bluetooth scanning starts **before** the QR code is displayed | The phone's first advert is never missed |
| TLS connections to both tunnel servers are opened **while the QR code is on screen** | After the scan only the WebSocket upgrade remains |
| IPv4 is tried before IPv6 | No stalls on networks with broken IPv6 |
| `TCP_NODELAY` and a single round-trip upgrade | Minimal latency per message |

Measured on a home broadband connection (Windows 10):

| Step | Before | After |
|---|---|---|
| Tunnel connection (`cable.auth.com`) | 3.6 – 6.8 s | **≈ 0.3 s** |
| Tunnel connection (`cable.ua5v.com`) | ≈ 1.1 s | **≈ 0.3 s** |

The remaining time, typically a few seconds, is spent on the phone: emitting the Bluetooth advert after the scan, the Noise handshake through the vendor's tunnel, and Face ID. This is comparable to signing in to a website with a passkey from another device.

---

## FAQ

**Can someone far away unlock my PC by scanning a photo of the normal (Bluetooth) QR code?**
No. After scanning, the phone must broadcast a Bluetooth LE advert that the PC can receive, so it must be physically near the PC (typically within about 10 m).

**My brother needs my PC while I am away. Can I unlock it remotely?**
Yes, with **Ask the owner** (on by default). On the lock screen he taps **Try another way: ask the owner to scan**, and the tile shows a different QR code. He sends you a photo of it. You open the code on your iPhone (in Photos, tap the code), confirm with Face ID, and the PC unlocks. Only passkeys paired with this PC are accepted, Face ID is required every time, and each code works once. You can turn it off in the app → **Ask the owner**.

**After a restart Windows goes straight to the desktop and KeyLink never shows. Why?**
The Windows account has no password. When a PC has a single account with an empty password, Windows signs it in automatically at start-up and never shows the sign-in screen. KeyLink now handles this: before pairing, the app checks the account and, if it has no password, shows **Create a Windows password**. The password you enter there becomes the Windows password and is saved for KeyLink. Pairing an iPhone is only offered after that. (A Windows Hello PIN is not enough: Windows needs the account password to sign in.)

**Can I change how the lock screen looks?**
Yes. The installer has a **Choose your lock screen** step with four designs (Graphite Vault, Blueprint, Brass Dial, Paper). KeyLink renders the chosen design at your screen resolution and sets it as the Windows lock and sign-in background. Windows always draws the QR tile and texts in the middle, in white, so every design keeps that area dark and clear.

**What if Bluetooth or Wi-Fi is switched off on the PC?**
KeyLink switches both radios back on at the lock screen. If Bluetooth still cannot be used, the lock screen falls back to the **Ask the owner** code, which needs no Bluetooth: the owner's iPhone can scan it directly.

**How many phones can unlock one PC?**
Up to 5. After each pairing the app asks for a name (phones do not share their name or model with PCs, so you type it, e.g. "Hammad's iPhone 14 Pro") and offers **Add another phone**. The **Phones** page lists every phone with its name, where the passkey is stored (iCloud Keychain, Google Password Manager, …) and the date it was added, with a **Remove** button for each.

**Does a single pairing cover both ways?**
Yes. The passkey created during pairing works for the Bluetooth code and for Ask the owner.

**Does Apple or Google see my data?**
The tunnel service only relays encrypted bytes. The Noise handshake keys are derived from the secret in the QR code, which never leaves the PC and the phone.

**What happens if the phone is lost?**
The passkey cannot be used without Face ID or the device passcode. Sign in with the Windows password and pair a new phone in the KeyLink app.

**Does it work offline?**
The PC needs internet access in both modes (Bluetooth only proves the phone is nearby; the passkey data travels over the internet). Right after a restart KeyLink waits for the network and retries every 3 seconds. Without internet, use the normal Windows sign-in.

---

## Troubleshooting

All components write to `C:\ProgramData\KeyLink\keylink.log`.

| Symptom | What to check |
|---|---|
| KeyLink tile not on the lock screen | The app shows **Lock screen: Active**. The log contains `SetUsageScenario … config=ok keys=N`. |
| Tile says *Turn on Bluetooth* | KeyLink could not switch the radio on (log line `bluetooth:`). Use **Try another way**, or enable Bluetooth. |
| *Ask the owner* page does not open on the phone | GitHub Pages must be enabled for this repository (Settings › Pages › Deploy from branch `main`, folder `/docs`). |
| Not working right after a restart | Check the log for `pre-connect … ok` (network up) and `BLE watcher restarted`. KeyLink keeps retrying until both are ready. |
| Camera does not show the passkey sheet | iOS 16+, iCloud Keychain on, scan the code straight on. |
| Stuck at *Connecting…* | PC internet access and Bluetooth; the phone must be near the PC. Check log lines `pre-connect`, `advert received`, `ws connected` and `handshake`. |
| *This passkey is not paired with this PC* | Pair the iPhone again in the app. |
| *KeyLink could not sign in* | The Windows password changed. Update it in the app → **Account**. |
| App shows **0 paired** after an update | Passkeys from the old web-link flow are not compatible. Pair again. |

---

## Uninstalling

- **Settings › Apps › KeyLink › Uninstall**, or
- KeyLink app → **Uninstall**

This removes the credential provider, configuration, files and shortcuts. Files still loaded by the lock screen are removed at the next restart.

---

## Setup still pending

- **GitHub Pages is not enabled yet**, so the Ask-the-owner link currently returns 404. Enable it once: repository **Settings › Pages › Source: Deploy from a branch › Branch `main`, folder `/docs` › Save**. The page is then served at `https://hammadansar49-prog.github.io/iphone-pc-unlocker-/r/`. Pair phones again after enabling it (the passkey belongs to this domain).

## Roadmap

- Validation on Android and Windows 11
- Signed installer and DLL (Authenticode)
- Optional *KeyLink only* mode (hide other sign-in tiles)
- Multiple Windows accounts per PC
- Multi-language UI

---

## Contact

**Developer contact:** [hammadansar49@gmail.com](mailto:hammadansar49@gmail.com)<br>
**Repository:** [github.com/hammadansar49-prog/iphone-pc-unlocker-](https://github.com/hammadansar49-prog/iphone-pc-unlocker-)

Bug reports and feature requests are welcome via GitHub Issues or email.
