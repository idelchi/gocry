#!/bin/bash
# shellcheck disable=all

# jscpd:ignore-start

set -euo pipefail

trap 'echo "🚨🚨 Tests failed! 🚨🚨"' ERR

echo "Running indeterministic tests..."

if ! command -v gogen &>/dev/null; then
  echo "gogen not found, installing..."
  mkdir -p ~/.local/bin
  export PATH="$HOME/.local/bin:$PATH"
  curl -sSL https://raw.githubusercontent.com/idelchi/gogen/refs/heads/main/install.sh | sh -s -- -v v0.0.0 -d ~/.local/bin
fi

echo "Installing gocry..."
go install -buildvcs=false .

# Create and move to temporary directory
TMPDIR=$(mktemp -d)

trap 'rm -rf "$TMPDIR"' EXIT
cd "${TMPDIR}"

# Generate encryption key
echo "Generating encryption key with length 32..."
export GOCRY_KEY=$(gogen key --length 32)
export GOCRY_QUIET=true
export GOCRY_DETERMINISTIC=false

echo "Starting test [Indeterministic, File mode]..."
# File mode
cat >test.sh <<'EOF'
echo "Hello, I am a file!"
EOF

# Test indeterministic encryption/decryption
cat test.sh | gocry encrypt test.sh >test.sh.enc

cat test.sh.enc | gocry decrypt test.sh.enc >test.sh.dec
[[ -f "test.sh.dec" ]] || (echo '❌ test [File mode]: Decrypted file was not created' && exit 1)
cmp -s test.sh.dec test.sh || (echo '❌ test [File mode]: File content changed' && exit 1)

echo "Starting test [Indeterministic, Line mode]..."
# Preserve mixed line endings and an unterminated last line.
printf 'public\nsecret ### DIRECTIVE: ENCRYPT\r\nlast' >test.sh

# Test indeterministic encryption/decryption
cat test.sh | gocry -m line encrypt test.sh >test.sh.enc
grep -q '^### DIRECTIVE: DECRYPT: ' test.sh.enc || (echo '❌ test [Line mode]: Missing encrypted line' && exit 1)

cat test.sh.enc | gocry -m line decrypt test.sh.enc >test.sh.dec
[[ -f "test.sh.dec" ]] || (echo '❌ test [Line mode]: Decrypted file was not created' && exit 1)
cmp -s test.sh.dec test.sh || (echo '❌ test [Line mode]: File content changed' && exit 1)

# A standalone directive includes the next line and its original separator.
printf '### DIRECTIVE: ENCRYPT\r\nsecret' >test.sh
cat test.sh | gocry -x -m line encrypt test.sh >test.sh.enc
grep -qx 'secret' test.sh.enc && (echo '❌ test [Line mode]: Next line left unencrypted' && exit 1)
cat test.sh.enc | gocry -m line decrypt test.sh.enc >test.sh.dec
cmp -s test.sh.dec test.sh || (echo '❌ test [Line mode]: Standalone directive changed' && exit 1)

# Unmarked binary data must pass through each filter unchanged.
printf '\0\377\r\n%70000s' x >test.bin
for workers in 1 4; do
  cat test.bin | gocry -j "${workers}" -m line encrypt test.bin >test.bin.enc
  cmp -s test.bin test.bin.enc || (echo '❌ test [Line mode]: Encryption changed unmarked bytes' && exit 1)
  cat test.bin | gocry -j "${workers}" -m line decrypt test.bin >test.bin.dec
  cmp -s test.bin test.bin.dec || (echo '❌ test [Line mode]: Decryption changed unmarked bytes' && exit 1)
done

echo "Starting test [Indeterministic, file mode]..."
# Indeterministic encryption
cat >test.sh <<'EOF'
<content>
<secret> ### DIRECTIVE: ENCRYPT
EOF

# Test indeterministic encryption/decryption
cat test.sh | gocry encrypt test.sh >test.sh.enc1
cat test.sh | gocry encrypt test.sh >test.sh.enc2
cat test.sh | gocry encrypt test.sh >test.sh.enc3

cmp -s test.sh.enc1 test.sh.enc2 && (echo '❌ test [Indeterministic, file mode]: File content did not change' && exit 1)
cmp -s test.sh.enc1 test.sh.enc3 && (echo '❌ test [Indeterministic, file mode]: File content did not change' && exit 1)
cmp -s test.sh.enc2 test.sh.enc3 && (echo '❌ test [Indeterministic, file mode]: File content did not change' && exit 1)

echo "Starting test [Indeterministic, line mode]..."
# Test indeterministic encryption/decryption
cat test.sh | gocry -m line encrypt test.sh >test.sh.enc1
cat test.sh | gocry -m line encrypt test.sh >test.sh.enc2
cat test.sh | gocry -m line encrypt test.sh >test.sh.enc3

cmp -s test.sh.enc1 test.sh.enc2 && (echo '❌ test [Indeterministic, line mode]: File content did not change' && exit 1)
cmp -s test.sh.enc1 test.sh.enc3 && (echo '❌ test [Indeterministic, line mode]: File content did not change' && exit 1)
cmp -s test.sh.enc2 test.sh.enc3 && (echo '❌ test [Indeterministic, line mode]: File content did not change' && exit 1)

rm -f test.sh test.sh.enc1 test.sh.enc2 test.sh.enc3 test.sh.enc test.sh.dec

echo "All tests passed! 🎉"

# jscpd:ignore-end
