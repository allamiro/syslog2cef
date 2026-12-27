#!/bin/sh
# Makes the certificates of tests/test_tls.py again. They are for tests only:
# their private keys are public. They are kept as files because the machines
# that build the packages may have no openssl command.
set -eu
cd "$(dirname "$0")"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
days=36500

# authority NAME SUBJECT [ISSUER]
authority() {
  printf 'basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\nsubjectKeyIdentifier=hash\n' > "$work/ext"
  issue "$1" "$2" "${3:-}"
}

# holder NAME SUBJECT ISSUER NAMES
holder() {
  printf 'subjectAltName=%s\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n' "$4" > "$work/ext"
  issue "$1" "$2" "$3"
}

issue() {
  openssl ecparam -name prime256v1 -genkey -noout | openssl pkcs8 -topk8 -nocrypt -out "$work/$1.key"
  openssl req -new -key "$work/$1.key" -subj "/CN=$2" -out "$work/$1.csr"
  if [ -n "$3" ]; then
    openssl x509 -req -in "$work/$1.csr" -CA "$work/$3.pem" -CAkey "$work/$3.key" -CAcreateserial \
      -days "$days" -sha256 -extfile "$work/ext" -out "$work/$1.pem"
  else
    openssl x509 -req -in "$work/$1.csr" -signkey "$work/$1.key" \
      -days "$days" -sha256 -extfile "$work/ext" -out "$work/$1.pem"
  fi
}

authority root 'Test root'
authority intermediate 'Test intermediate' root
authority stranger 'Another root'
holder receiver receiver.example.com intermediate 'DNS:localhost,IP:127.0.0.1'
holder misnamed other.example.com intermediate 'DNS:other.example.com'
holder sender sender.example.com intermediate 'DNS:sender.example.com'
holder outsider outsider.example.com stranger 'DNS:localhost,IP:127.0.0.1'

cp "$work/root.pem" root.pem
cp "$work/intermediate.pem" intermediate.pem
for name in receiver misnamed sender; do
  cat "$work/$name.pem" "$work/intermediate.pem" > "$name.pem"
  cp "$work/$name.key" "$name.key"
done
cat "$work/outsider.pem" "$work/outsider.key" > outsider.pem
openssl pkcs8 -topk8 -in "$work/receiver.key" -passout pass:test -out encrypted.key

# A certificate that names its host in the subject only, as old ones do.
openssl ecparam -name prime256v1 -genkey -noout | openssl pkcs8 -topk8 -nocrypt -out "$work/nameless.key"
openssl req -new -x509 -key "$work/nameless.key" -subj "/CN=localhost" -days "$days" -sha256 -out "$work/nameless.pem"
cat "$work/nameless.pem" "$work/nameless.key" > nameless.pem
