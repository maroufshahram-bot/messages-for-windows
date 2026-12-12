# Messages for Windows

[راهنمای فارسی](README.fa.md) · [Release notes / یادداشت انتشار](CHANGELOG.md)

Send and receive SMS using your Windows PC’s built-in cellular modem and SIM. Messages is an independent desktop app originally built for a Surface Pro 7+ LTE.

## Download and use

1. Download `Messages-1.0.0-Setup.exe` from the v1.0.0 release and run it. Setup installs for the current Windows user. If you have an older version open, choose **Exit** from its tray menu before upgrading.
2. Open **Messages** from the Start menu and choose **Start listening**. To send a message, choose **New SMS** and enter a number or select a recipient from **Recent** or **Windows Contacts**.
3. Closing the window keeps the app in the system tray. To stop listening and quit, right-click the tray icon and choose **Exit**. To launch in the tray at sign-in, enable **Settings → Start with Windows**.

The installer is unsigned. Smart App Control may block it on some devices.

## Features

- Search SMS conversations, pin or archive chats, mute individual senders, and select multiple messages.
- Choose six themes, preview changes, and select installed Persian and English fonts independently.
- Read local `.contact` files from the Windows Contacts folder. Outlook and Phone Link contacts are separate sources.
- Keep SMS history in a local store protected by Windows DPAPI for the current user. Create password-encrypted backups and restore them in the Windows app.

## Compatibility

Requires Windows 10 or 11 (x64), Microsoft Edge WebView2 Runtime, and a cellular modem and driver that support SMS through Windows mobile broadband APIs. **Start listening** receives new SMS while the app runs. Compatibility varies by modem, driver, SIM and operator. Interactive USSD is experimental and depends on the modem and network. A sent message has been submitted to the modem. Carrier delivery receipts are not shown.

## Build from source

Use Go 1.24.5 or later and NSIS 3 with its standard Modern UI and System plugin. In PowerShell, from the repository root:

```powershell
go test ./...
$env:GOOS = "windows"
$env:GOARCH = "amd64"
go build -trimpath -ldflags="-H=windowsgui" -o ../Messages.exe .
makensis installer.nsi
```

The installer build writes `../Messages-1.0.0-Setup.exe`. The app uses the checked-in Windows resources.

## License

See [LICENSE](LICENSE) for the application’s MIT license and [LICENSES](LICENSES/) for third-party notices.
