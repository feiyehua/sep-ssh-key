# SEP SSH Agent

iOS 16+ rootless jailbreak package. The SwiftUI app creates a Secure Enclave P-256 key, publishes only the SSH public key, and approves individual signature requests with Face ID. The independent `launchd` service runs as `mobile` and keeps the OpenSSH socket available when the app is closed. It never loads the private key.

## Build and install

Build with Theos and the iPhoneOS SDK supplied with the active Xcode:

```sh
make package FINALPACKAGE=1
```

Remove the old TrollStore prototype first if it is installed, to avoid two apps registering the same bundle ID. Open the resulting `.deb` in Sileo. The package registers the app and starts the agent; no separate installation or terminal app is required. `make ipa FINALPACKAGE=1` is available for testing App launch and key creation in TrollStore only; it does not install the `launchd` service. Do not install both packages together.

Open SEP SSH Agent and tap **Create or load SSH key**. Use any existing terminal that runs the device's OpenSSH as `mobile` and can access the local Unix socket:

```sh
export SSH_AUTH_SOCK=/var/mobile/Library/SEPSSHAgent/agent.sock
ssh-add -l
ssh-add -T /var/mobile/Library/SEPSSHAgent/identity.pub
```

`ssh-add -l` lists the key without prompting. `ssh-add -T` tests signing without connecting to a remote host. The daemon asks `uiopen` to bring the app forward; if iOS does not open it, unlock the phone and open it manually within 30 seconds. Tap **Sign with Face ID** to approve. Canceling, rejecting or timing out returns a failure to OpenSSH.

The agent is designed for trusted processes on the same jailbroken device. It does not treat other processes running as `mobile` as a separate security boundary. Sandbox-confined terminal apps may be unable to open the socket.
