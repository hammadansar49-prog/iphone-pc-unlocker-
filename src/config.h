#pragma once
// Relay built into the installer. Change this when the permanent Cloudflare relay is deployed.
// Can also be overridden at install time:  KeyLinkSetup.exe /relay=https://...
#define KL_DEFAULT_RELAY L"https://harvest-closing-xml-peer.trycloudflare.com"
#define KL_VERSION L"1.0.0"
