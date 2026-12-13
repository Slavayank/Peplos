# Peplos

Peplos is a portable KeePass database manager for Windows, written in Rust. It opens an existing database or creates a new one and works without installation.

**[Download Peplos for Windows](https://github.com/Slavayank/Peplos/releases/latest)**

![Peplos artwork — a vault dial and key with gold accents](https://raw.githubusercontent.com/Slavayank/Slavayank/main/peplos.webp)

## Download and run

1. Download `Peplos.exe` from the [latest release](https://github.com/Slavayank/Peplos/releases/latest).
2. Save the file wherever convenient and run it on Windows x64.
3. Pick an existing KeePass database or create a new one by setting a master password.

The program is not signed with a digital certificate, so Windows may show an unknown-publisher warning. The SHA-256 published next to the release file can be checked in PowerShell: `Get-FileHash .\Peplos.exe -Algorithm SHA256`.

## Interface language

The interface is available in English and Russian. A fresh install starts in English; the language can be switched on the welcome screen or in the database settings (gear icon, Overview tab).

## Features

- Reads and writes KDBX 3.1 and 4.0; creates KDBX 4.0 databases with a master password, Argon2id and a choice of AES-256, Twofish or ChaCha20.
- Opens existing databases with a password, a key file, or both.
- Search, create and edit entries and folders, icons and recycle bin.
- `Ctrl+C` copies the password, `Ctrl+B` the login, `Ctrl+S` saves the database. The password is removed from the clipboard after 60 seconds if its contents have not changed.
- `Ctrl+V` types the login and password into the previous window (autotype); the password never touches the clipboard. In text fields the shortcut works as a normal paste.
- Optional synchronization over explicit FTPS with certificate verification. The FTPS password is stored in the settings protected by Windows DPAPI for the current user. The system `curl.exe` performs the transfer.
- At startup the local database opens immediately; synchronization with the server is checked in the background. If the copies differ, Peplos notifies you and, when there are conflicting entries, shows the comparison dialog right away.

KDBX 4 databases created by Peplos 0.1.0 can be opened in the new version and converted via "Save As": pick a new name and verify the result in KeePass. Keep the original copy until you have verified it.

Settings and the list of recent databases are stored in `%APPDATA%\Peplos`, not in the program folder. Do not add databases or key files to the repository.

## Security and limitations

Peplos has not undergone an independent security audit. Keep backups of your databases and verify KeePass compatibility before trusting important data. A forgotten master password cannot be recovered. Automatic locking, built-in updates and automatic backups are not implemented yet. If the program is killed forcibly, the timed clipboard cleanup will not run; other applications may read the clipboard before it is cleared. KDBX 4 databases with attachments are not supported yet: Peplos will refuse to open or save them to avoid losing attachments. Editing support for some KeePass features is limited. Twofish in stock KeePass requires a separate plugin. Editing the same database from several programs at once is not supported. Plain FTP without TLS is never used.

## Building

Requires Windows x64, Rust via rustup and Microsoft C++ Build Tools with the Windows SDK. The Rust version is pinned in `rust-toolchain.toml`, dependencies in `Cargo.lock`.

```powershell
powershell -ExecutionPolicy Bypass -File .\build.ps1
```

The result is `Peplos.exe` and its SHA-256 file. Tests:

```powershell
cargo test --locked --target x86_64-pc-windows-msvc
```

For code signing, the script supports an optional `-Sign` parameter; published releases may stay unsigned. Pinned versions make builds easier to repeat, but byte-for-byte reproducibility is not yet confirmed.

## License

Peplos's own code is distributed under the [MIT License](LICENSE). The bundled `keepass-rs` library and fonts keep their licenses and notices in the respective `vendor/` and `assets/fonts/` directories.
