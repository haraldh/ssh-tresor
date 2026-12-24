# Recovery and SSH key rotation

Before retiring a login key, check every tresor that might depend on it.
Removing a login key from a server does nothing to the slots in your files.
If you lose the last working identity, you cannot add a recovery slot.

Keep a separate recovery identity (standard Ed25519 or RSA) that you can
restore even if you lose your usual device. Protect its private key and
make sure you can recover its passphrase independently. Test from that
backup. An agent entry or a public key alone is no backup.

## Practice with disposable data

With OpenSSH, Bash and ssh-tresor on your PATH, paste the whole block.
OpenSSH starts a temporary agent for the child shell and stops it when
the shell exits. Only that agent is cleared. The unprotected keys, sample
and backup are temporary and deleted on exit, even if a check fails.
Never substitute real keys or files in this drill.

Compare the SHA256 fingerprints in `list-keys` (loaded identities) with
`list-slots` (file recipients). A match alone does not prove recovery.
Each check loads just one key and compares decrypted bytes silently.

```bash
ssh-agent bash <<'DRILL'
set -euo pipefail
umask 077
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"
printf 'disposable sample\n' > sample
for key in old recovery replacement; do
    ssh-keygen -q -t ed25519 -N '' -C "$key" -f "$key"
done
fingerprint() {
    ssh-keygen -E sha256 -lf "$1.pub" | awk '{print $2}'
}
old=$(fingerprint old)
recovery=$(fingerprint recovery)
replacement=$(fingerprint replacement)

check_alone() {
    ssh-add -D
    ssh-add "./$1"
    ssh-tresor list-keys
    ssh-tresor decrypt demo.tresor | cmp -s sample -
    echo "Verified $1 alone"
}

# Start with one login key. Back up before editing.
ssh-add ./old
ssh-tresor encrypt -k "$old" < sample > demo.tresor
cp demo.tresor original.tresor

# Adding a slot requires both a working key and the new key.
ssh-add ./recovery
ssh-tresor list-keys
ssh-tresor add-key -i -k "$recovery" demo.tresor
ssh-tresor list-slots demo.tresor
check_alone recovery

# Rotate the login key while keeping the recovery slot.
cp demo.tresor before-rotation.tresor
ssh-add ./replacement
ssh-tresor list-keys
ssh-tresor add-key -i -k "$replacement" demo.tresor
ssh-tresor list-slots demo.tresor
check_alone replacement

# Only proceed after the replacement worked on its own.
# remove-key needs the old identity loaded to resolve its fingerprint.
ssh-add ./old
ssh-tresor remove-key -i -k "$old" demo.tresor
ssh-tresor list-slots demo.tresor
check_alone replacement
check_alone recovery

# The old key still opens the backup, but should fail on the edited file.
ssh-add -D
ssh-add ./old
ssh-tresor decrypt before-rotation.tresor | cmp -s sample -
if ssh-tresor decrypt demo.tresor > /dev/null 2>&1; then
    echo "Old key still works" >&2
    exit 1
fi
echo "Rotation verified"
DRILL
```

## Before retiring a real key

For routine rotation, keep a protected backup before each edit. Follow
the same order above for every file. If verification fails, stop and keep
the old key and backups. Confirm that only the intended fingerprints
remain and test each remaining key alone. Older backups may still require
the old key, especially those made before you added recovery. Restore and
migrate those copies or retain secure access to the old key until the
backups expire.

**Suspected compromise requires a fresh master key.** Removing a slot
only changes the edited file. It cannot revoke prior copies or a master
key someone already recovered. On a trusted system, rotate exposed
credentials at their source and use `encrypt` to create a fresh tresor
with the updated data and only trusted identities. Verify each identity
independently. Revoke compromised SSH login access separately.
