# ssh-tresor

Encrypt and decrypt secrets using SSH agent keys.

ssh-tresor encrypts secrets with a random AES-256-GCM master key. It uses SSH agent signatures to derive the keys that wrap that master key. **Both encryption and decryption with ssh-tresor require signing access.** A public key alone is insufficient.

Treat the signature like a secret. Anyone with the file and the matching signature can recover the data without further agent access. Use a trusted agent and protect access to its socket.

**Independent review pending.** See the [v3 threat model](ssh-vault-spec.md#security-model) and [review status](REVIEW.md).

## Features

- **Agent-based signing** – ssh-tresor requests signatures without reading your SSH private key
- **Multi-key support** – encrypt for multiple SSH keys (LUKS-style slots)
- **Agent forwarding** – use only on hosts you trust with your secrets (see [Threat model](#threat-model))
- **Armored output** – optional base64 format with headers

## Supported keys

New slots support only standard Ed25519 and RSA keys. SK-Ed25519 security keys sign an authenticator counter that can change between requests, so signing the same challenge may produce a different slot key. Explicit selection with `encrypt -k` or `add-key -k` rejects unsupported keys, including SK-Ed25519, ECDSA and DSA. Default encryption and `add-key --all` skip them. Both `list-keys` formats mark them with `[unsupported for encryption]`.

For each new slot, `encrypt` and `add-key` ask the agent to sign the same challenge twice. The second request may trigger another confirmation prompt. ssh-tresor checks that the second signature unlocks the original master key. This checks current agent behavior only and cannot guarantee future recovery. `add-key --all` reports failed additions and saves only verified slots. If every attempted addition fails, the file stays unchanged.

Decryption and key rotation still try existing SK-Ed25519 slots. If your authenticator reproduces the original signature, use `add-key` to add a supported key and verify that it can decrypt the tresor before removing the old slot.

## Installation

```bash
cargo install ssh-tresor
```

Or build from source:

```bash
git clone https://github.com/haraldh/ssh-tresor
cd ssh-tresor
cargo build --release
```

### Nix

Run directly:

```bash
nix run github:haraldh/ssh-tresor -- --help
```

Or add to your flake:

```nix
{
  inputs.ssh-tresor.url = "github:haraldh/ssh-tresor";

  outputs = { nixpkgs, ssh-tresor, ... }: {
    nixosConfigurations.myhost = nixpkgs.lib.nixosSystem {
      modules = [{
        nixpkgs.overlays = [ ssh-tresor.overlays.default ];
        environment.systemPackages = with pkgs; [ ssh-tresor ];
      }];
    };
  };
}
```

## Threat model

- **Offline file disclosure.** A copy of the tresor alone does not reveal the plaintext. It does contain each slot’s challenge and SSH key fingerprint.
- **Local socket access.** A process with the file and access to your agent socket (`SSH_AUTH_SOCK`) can ask the agent to sign a stored challenge. If the agent permits the request with the matching identity, the process can derive the wrapping key and decrypt the file without obtaining the SSH private key. Private key storage and confirmation prompts depend on your agent and its configuration.
- **Forwarded agents.** With `ssh -A`, processes that can use the forwarded socket on the remote host can make the same requests. A compromised host can retain signatures, keys or plaintext. Disconnecting cannot revoke material already obtained. See [OpenSSH’s forwarding warning](https://man.openbsd.org/ssh.1#A).

For isolation, use a dedicated SSH identity in a separate agent and point `SSH_AUTH_SOCK` at its socket when running ssh-tresor. Keep that socket local. Loading the dedicated identity into an agent you forward still exposes it to signing requests that the agent permits.

## Usage

```bash
# List available keys in agent
ssh-tresor list-keys

# Encrypt (uses first supported key)
echo -n "secret" | ssh-tresor encrypt -a > secret.tresor

# Encrypt for multiple keys
echo -n "secret" | ssh-tresor encrypt -k SHA256:abc -k SHA256:def -o secret.tresor

# Decrypt (auto-detects matching key)
ssh-tresor decrypt secret.tresor

# List keys that can decrypt a tresor
ssh-tresor list-slots secret.tresor

# Add a key to existing tresor
ssh-tresor add-key -k SHA256:newkey < secret.tresor > updated.tresor

# Add all available keys from agent
ssh-tresor add-key --all < secret.tresor > updated.tresor

# Modify tresor in-place
ssh-tresor add-key -i -k SHA256:newkey secret.tresor
ssh-tresor add-key -ia secret.tresor  # add all keys in-place

# Remove a key from tresor
ssh-tresor remove-key -k SHA256:oldkey < secret.tresor > updated.tresor
ssh-tresor remove-key -i -k SHA256:oldkey secret.tresor  # in-place

# Generate shell completions
ssh-tresor completions bash > ~/.local/share/bash-completion/completions/ssh-tresor
ssh-tresor completions zsh > ~/.zfunc/_ssh-tresor
ssh-tresor completions fish > ~/.config/fish/completions/ssh-tresor.fish
```

## Use Cases

Store encrypted credentials in config files, decrypted automatically when your SSH key is available:

```toml
# ~/.config/meli/config.toml
server_password_command = "ssh-tresor decrypt ~/.config/meli/imap.tresor"
```

Use with Claude Code to securely store your API key:

```bash
# Encrypt your API key
echo -n "sk-ant-..." | ssh-tresor encrypt -a > ~/.config/claude/api-key.tresor

# Configure Claude Code (~/.claude/settings.json)
{
  "apiKeyHelper": "ssh-tresor decrypt ~/.config/claude/api-key.tresor"
}
```

## Wire Format (v3)

```
Header:     SSHTRESR (8) + version (1) + slot_count (1)
Slots[]:    fingerprint (32) + challenge (32) + nonce (12) + encrypted_key (48)
Data:       nonce (12) + ciphertext (variable, includes 16-byte auth tag)
```

Each slot encrypts the same master key using a different SSH key. The master key encrypts the actual data. Removing a slot leaves the master key and encrypted data unchanged. It cannot revoke access through copies of the old file.

## License

MIT OR Apache-2.0
