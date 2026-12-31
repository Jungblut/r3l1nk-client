#!/bin/sh
# Issues the certificate for one robot, creating the fleet's CA on first use.
# Needs OpenSSL 3.5 or newer.
#
# Usage: ./issue-certificate.sh <MAC address, e.g. a0:b1:c2:d3:e4:f5>
set -eu
cd "$(dirname "$0")"
umask 077

address=$(printf %s "${1:?MAC address missing}" | tr -d ':-' | tr 'A-F' 'a-f')
case $address in
    *[!0-9a-f]*) echo "Not a MAC address: $1" >&2; exit 1 ;;
esac
[ ${#address} -eq 12 ] || { echo "Not a MAC address: $1" >&2; exit 1; }

mkdir -p certs
if [ ! -e certs/ca.key ]; then
    # Whoever has ca.key can add robots to the fleet. Keep it off the robots, and offline.
    date -u +%Y%m%d000000Z > certs/ca.start
    openssl genpkey -algorithm ML-DSA-44 -out certs/ca.key
    openssl req -x509 -new -key certs/ca.key -subj "/CN=Robot Fleet CA" \
        -not_before "$(cat certs/ca.start)" -days 3650 \
        -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign" \
        -out certs/ca.pem
    openssl x509 -in certs/ca.pem -outform der -out certs/ca.crt.der
fi

mkdir -p "certs/$address"
openssl genpkey -algorithm ML-DSA-44 -outform der -out "certs/$address/robot.key.der"
openssl req -new -key "certs/$address/robot.key.der" -keyform der -subj "/CN=$address" \
    -out "certs/$address/robot.csr"
cat > "certs/$address/extensions" << EXTENSIONS
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
subjectAltName=URI:r3l1nk:$address
EXTENSIONS
# Backdated, because robots without a real-time clock start in the past (see main.rs)
openssl x509 -req -in "certs/$address/robot.csr" -CA certs/ca.pem -CAkey certs/ca.key \
    -not_before "$(cat certs/ca.start)" -days 365 -extfile "certs/$address/extensions" \
    -outform der -out "certs/$address/robot.crt.der"
rm "certs/$address/robot.csr" "certs/$address/extensions"

# main.rs embeds the certificate in certs/robot
rm -f certs/robot
ln -s "$address" certs/robot
echo "The next build is for the robot with address $address"
