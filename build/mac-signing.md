# Signing the Mac apps

The **Mac apps** workflow (Actions tab) signs with the owner's Apple Developer ID and has Apple check the result. It needs five repository
secrets, under Settings > Secrets and variables > Actions. Never commit any of these or send them to anyone. The signature shows the
owner's name.

| Secret | What it is |
|---|---|
| `MAC_CERTIFICATE` | The Developer ID Application certificate with its key, as a `.p12` file in Base64 |
| `MAC_CERTIFICATE_PASSWORD` | The password chosen for that `.p12` file |
| `APPLE_API_KEY` | The whole text of the App Store Connect API key (`.p8`) |
| `APPLE_API_KEY_ID` | The key's ID |
| `APPLE_API_ISSUER` | The Issuer ID shown above the list of keys |

## Make the certificate on Windows

In PowerShell, with [Git for Windows](https://git-scm.com) installed:

```powershell
mkdir "$HOME\apple-signing"; cd "$HOME\apple-signing"
$ssl = "$env:ProgramFiles\Git\usr\bin\openssl.exe"
& $ssl req -new -newkey rsa:2048 -nodes -keyout homeguard.key -out homeguard.csr -subj "/CN=HomeGuard signing"
```

At <https://developer.apple.com/account/resources/certificates/add>, choose **Developer ID Application**, upload `homeguard.csr`, and save
the downloaded `developerID_application.cer` in the same folder. Then, in the same window:

```powershell
& $ssl x509 -inform DER -in developerID_application.cer -out homeguard.pem
& $ssl pkcs12 -export -inkey homeguard.key -in homeguard.pem -out homeguard.p12 -certpbe PBE-SHA1-3DES -keypbe PBE-SHA1-3DES -macalg sha1
[Convert]::ToBase64String([IO.File]::ReadAllBytes("$PWD\homeguard.p12")) | Set-Clipboard
```

The second command asks for a new password twice. The third copies the text for `MAC_CERTIFICATE`. Keep `homeguard.p12` and its password
somewhere safe, such as a password manager, then delete the folder.

## Make the API key

In [App Store Connect](https://appstoreconnect.apple.com/access/integrations/api), add a team key with the **Developer** role. The `.p8` file
can be downloaded only once.

If the certificate or key is ever exposed, revoke it on the same Apple pages.

## If Apple takes long

Apple can hold a developer's first app for a day or more, and the build stops waiting after an hour. Do not send it again meanwhile. Run the
**Apple check status** workflow, and run **Mac apps** again once it says `Accepted`.
