#!/bin/sh
# Regenerates the test certificates. Needs OpenSSL 3.5 or newer.
#
# TEST KEYS ONLY: the private keys here are public. This also shows how to
# provision real robots, where every robot gets its own key and certificate and
# the CA key stays offline.
set -eu
cd "$(dirname "$0")"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

ca() { # file, subject, extensions...
    file=$1 subject=$2 usage=$3 constraints=$4
    openssl genpkey -algorithm ML-DSA-44 -out "$tmp/$file.key"
    openssl req -x509 -new -key "$tmp/$file.key" -subj "$subject" -days 36500 \
        -addext "basicConstraints=critical,$constraints" -addext "keyUsage=critical,$usage" \
        -outform der -out "$file.crt.der"
}

# Issue a certificate signed by a CA: file, CA, key algorithm; extensions on stdin
leaf() {
    file=$1 ca=$2 algorithm=${3:-ML-DSA-44}
    cat > "$tmp/ext"
    openssl x509 -inform der -in "$ca.crt.der" -out "$tmp/ca.pem"
    openssl genpkey -algorithm "$algorithm" -out "$tmp/$file.key"
    openssl req -new -key "$tmp/$file.key" -subj "/CN=$file" -out "$tmp/csr"
    openssl x509 -req -in "$tmp/csr" -CA "$tmp/ca.pem" -CAkey "$tmp/$ca.key" ${validity:--days 36500} \
        -extfile "$tmp/ext" -outform der -out "$file.crt.der" 2> /dev/null
}

key() { openssl pkey -in "$tmp/$1.key" -outform der -out "$1.key.der"; }

robot() { # address
    printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n'
    printf 'subjectAltName=URI:r3l1nk:%s\n' "$1"
}

ca ca "/CN=Test Fleet CA" keyCertSign,cRLSign CA:TRUE
ca same-name-ca "/CN=Test Fleet CA" keyCertSign,cRLSign CA:TRUE
ca not-a-ca "/CN=Not A CA" digitalSignature CA:FALSE

robot 010101010101 | leaf robot1 ca && key robot1
robot 020202020202 | leaf robot2 ca && key robot2
robot 030303030303 | leaf robot3 ca && key robot3
robot 020202020202 | leaf forged2 same-name-ca && key forged2
robot 020202020202 | leaf wrong-algorithm ca ML-DSA-65

# Valid from 2028 to 2034, unlike its CA
robot 020202020202 > "$tmp/in"
validity="-not_before 20280101000000Z -not_after 20340101000000Z"
leaf short-lived ca < "$tmp/in"
validity=

# Each of these must be rejected for the reason in its name
printf 'basicConstraints=critical,CA:TRUE\nkeyUsage=critical,digitalSignature,keyCertSign\nsubjectAltName=URI:r3l1nk:020202020202\n' | leaf leaf-is-ca ca
printf 'keyUsage=critical,keyEncipherment\nsubjectAltName=URI:r3l1nk:020202020202\n' | leaf wrong-usage ca
printf 'subjectAltName=URI:r3l1nk:020202020202\n' | leaf no-usage ca
printf 'keyUsage=critical,digitalSignature\n' | leaf no-address ca
printf 'keyUsage=critical,digitalSignature\nsubjectAltName=URI:r3l1nk:020202020202,URI:r3l1nk:030303030303\n' | leaf two-addresses ca
{ robot 020202020202; printf '1.2.3.4.5=critical,ASN1:NULL\n'; } | leaf unknown-critical ca
