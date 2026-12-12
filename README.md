# KeyLink: iPhone se Windows PC unlock

Windows ki lock screen (aur startup login) par QR code dikhta hai. Aap iPhone camera se scan karte hain, Face ID karte hain, aur PC unlock ho jata hai. **Same Wi-Fi ki zaroorat nahi.** Bas PC aur phone dono par internet hona chahiye.

## Kaise kaam karta hai
```
Lock screen (KeyLinkCP.dll)          Relay (Cloudflare, free)          iPhone (Safari, koi app nahi)
  QR: https://relay/u#<random>  ───────────────────────────────────▶   camera scan → page khulta hai
  long-poll /api/wait  ◀──────  signed answer  ◀──── /api/answer ◀──   Face ID passkey signature
  signature verify (PC khud) → saved account se login
```
- Har QR sirf ek baar chalta hai aur har 3 minute mein badal jata hai.
- PC signature ki jaanch us public key se karta hai jo pairing ke waqt save hui thi. Relay hack bhi ho jaye to wo PC unlock nahi kar sakta.
- Windows password DPAPI se encrypted hai, aur registry key sirf SYSTEM aur Administrators parh sakte hain.
- Normal password/PIN tile hamesha mojood rehta hai (fallback).
- Passkey iCloud Keychain mein sync hoti hai, is liye usi Apple ID wale doosre iPhone bhi kaam karenge.

## 1) Relay deploy karein (sirf ek dafa, free)
```powershell
cd relay
npx wrangler login
npx wrangler deploy
```
Ye ek URL dega, jaise `https://keylink.NAME.workers.dev`. Ye URL setup mein lagega.

## 2) Build karein
Visual Studio 2022 Build Tools ("Desktop development with C++") chahiye. Phir:
```powershell
.\build.bat
```
Isse ek hi file banegi: `out\KeyLinkSetup.exe` (graphical installer, lock screen DLL iske andar hai).
Relay ka URL `src\config.h` mein `KL_DEFAULT_RELAY` hai. Pakka relay banne par wahan badal kar dobara build karein.

## 3) Kisi bhi PC par install
Sirf `KeyLinkSetup.exe` us PC par copy karke double-click karein. Ye wizard khulega:
1. **Welcome**: "Install" dabayein.
2. **Windows account**: username pehle se bhara hota hai. Windows password daalein (PIN nahi).
3. **Pair iPhone**: screen ka QR iPhone camera se scan karein, "Passkey banayein" dabayein aur Face ID karein.
4. **Finish**: Win+L dabayein, "KeyLink" tile chunein, QR scan karein aur Face ID karein. PC unlock ho jayega.

KeyLink `C:\Program Files\KeyLink` mein install hota hai.
Hatane ke liye: Settings › Apps › KeyLink › Uninstall.
Doosra iPhone jodne ke liye setup dobara chalayein.

## Note
- Pehle Virtual Machine mein test karein.
- Windows password badlein to setup dobara chalayein.
- Startup par login screen tak PC ka internet chalna chahiye. Ethernet aur saved Wi-Fi aam tor par chalte hain.
