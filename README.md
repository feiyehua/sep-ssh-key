# SEP SSH Agent

iOS 16+ rootless jailbreak package. The SwiftUI app manages Secure Enclave P-256 and P-384 keys. The shared Keychain access group holds device-bound CryptoKit representations for P-256 and permanent Secure Enclave key references for P-384. The `launchd` service runs as `mobile` and signs with Secure Enclave only for keys created without Face ID. Face ID remains enforced by Secure Enclave for the other keys.

## Build and install

Build with Theos and the iPhoneOS SDK supplied with the active Xcode:

```sh
make package FINALPACKAGE=1
```

Remove the old TrollStore prototype first if it is installed, to avoid two apps registering the same bundle ID. Open the resulting `.deb` in Sileo. The package registers the app and starts the agent; no separate installation or terminal app is required. `make ipa FINALPACKAGE=1` is available for testing App launch and key creation in TrollStore only; it does not install the `launchd` service. Do not install both packages together.

Open SEP SSH Agent and tap **Add SSH Key**. Choose P-256 (default) or P-384, a comment, and whether to require Face ID. The signing policy cannot be changed after creation. Long-press a key to edit its comment, copy the OpenSSH public key (**Copy Public Key**) or its absolute file path (**Copy Public Key Path**), or delete it. Upgrades retain the existing P-256 key and its Face ID policy.

P-384 uses Security.framework with the Secure Enclave token and ECDSA/SHA-384, following [Secretive’s implementation](https://github.com/maxgoedjen/Secretive/blob/4a5439939ac42916ed1470f2c5a236a11737004a/Sources/Packages/Sources/SecureEnclaveSecretKit/BackportP384.swift). Each key has a unique application tag for lookup. Support depends on the device and iOS version. If creation fails, the app reports the error and never substitutes a software key. Existing P-256 keys cannot be converted. Add the new public key to your server before retiring an old key.

The **SSH agent** section displays the full `SSH_AUTH_SOCK` path. Long-press it to copy the path.

Use any existing terminal that runs the device's OpenSSH as `mobile` and can access the local Unix socket:

```sh
export SSH_AUTH_SOCK=/var/mobile/Library/SEPSSHAgent/agent.sock
ssh-add -l
ssh-add -L
```

`ssh-add -l` lists fingerprints and `ssh-add -L` prints public keys. The app exports each key as a `.pub` file under `/var/mobile/Library/SEPSSHAgent`, with the file name shown below the fingerprint. `ssh-add -T path/to/a-public-key.pub` tests signing without connecting to a remote host.

Only Face ID requests bring the app forward. If iOS does not open it, unlock the phone and open it manually within 30 seconds. For direct keys, the daemon checks Time Sensitive notification settings before asking Secure Enclave to sign. It returns the signature only after iOS accepts the notification, without opening the app. In the app's **Notifications** section, request permission, open iOS settings, or send a test notification without signing anything. The most recent direct-signing failure appears in the app's SSH agent section and in `last-signing-error.txt` in the agent directory. No network push service is used.

The agent is designed for trusted processes on the same jailbroken device. It does not treat other processes running as `mobile` as a separate security boundary. Sandbox-confined terminal apps may be unable to open the socket.

The approval popup shows the SSH key name and, when available, the local process that connected to the agent and its parent processes. With agent forwarding, the local process chain does not identify the original remote requester.

On supported jailbroken iOS versions, enable **Return to previous app after approval** under **SSH agent** to switch back after a successful Face ID signature or an explicit rejection. The daemon remembers the app that was in the foreground before it opened SEP SSH Agent. If you switch away from the approval screen, the request expires, or the foreground app cannot be detected, it does not switch apps. Direct-signing keys never switch apps.
