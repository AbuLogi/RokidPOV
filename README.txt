LOCAL POV 1.0 | Rokid Glasses with display
Experimental. Installation, camera access and live calls have not been tested on hardware.
This is an independent app. It does not add a camera option to WhatsApp.

1. Transfer LocalPOV.apk to the iPhone Files app. Keep the .apk extension.
2. Pair the glasses with Hi Rokid. In Home > Toolbox > Glasses app management,
   choose the install option and select LocalPOV.apk. Labels vary by app version.
3. Connect both devices to the same trusted private Wi-Fi network. Bluetooth alone
   cannot carry the video. Avoid guest networks and networks with client isolation.
4. Open Local POV on the glasses and allow camera access. Keep the app open.
   The camera starts upon opening. Type the entire http:// address including :8080
   into Safari and allow local network access if prompted. Enter the 8-digit PIN.
   Confirm that the image moves before making the call. Tap to show rotate/fit.
5. Enable Do Not Disturb. Start a WhatsApp video call with video on. Choose
   ... > Share Screen > Start Sharing (or Start Broadcast). Return to Safari.
   Swipe the floating call window to the side if needed. Leave the phone unlocked.
6. End screen sharing in WhatsApp and exit Local POV on the glasses using Back.
   Disconnect in Safari ends viewing only. Exit the glasses app to stop capture.

PRIVACY
WhatsApp screen sharing can expose everything visible on your phone. The Wi-Fi
hop uses unencrypted HTTP. Anyone able to monitor that traffic could see the PIN
and images. Only use on trusted private Wi-Fi, never forward port 8080, and
obtain permission from people you film. No cloud relay, audio capture or recording
in this APK. The only Android permissions are camera and internet.

TROUBLESHOOTING
- Reopen the glasses app after a Wi-Fi change or 15 failed PIN attempts.
  Each new session generates a new PIN. Use the current address and PIN.
- The listener expects a wlan interface with private IPv4. Enter http:// explicitly.
- Check camera permission in Toolbox and close other camera or streaming apps.
  The APK uses Android's legacy Camera preview API with NV21 frames and requests
  640x480, falling back to default preview settings. Firmware may restrict this API.
- A paused or sleeping glasses app stops streaming. If a new session starts,
  reconnect in Safari before restarting screen sharing.
- Uninstall first if replacing the APK with another locally signed build.

SOURCE AND LOCAL CHECKS
Use Windows PowerShell 5.1 with .NET 4.8 and Node.js 20 or newer, in this folder.
No dependency download is needed after Node.js and .NET are installed.

node manifest.cjs
node build.cjs
node check.cjs
node viewer-test.cjs
powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File .\pack.ps1
powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File .\pack.ps1 -VerifyOnly

manifest.cjs writes readable and binary Android XML. build.cjs is the activity
source, written using the small Dalvik assembler in dex.cjs. viewer.html is
embedded in the DEX. check.cjs checks structure, not Android runtime type flow.
viewer-test.cjs uses simulated replies. pack.ps1 creates a new ephemeral signing
key for each build and checks the APK v2 signature. The original key is not saved.

https://global.rokid.com/pages/faq
https://faq.whatsapp.com/1339237313658883/?cms_platform=iphone

