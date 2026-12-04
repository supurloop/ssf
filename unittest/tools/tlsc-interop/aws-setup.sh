#!/bin/bash
# Creates what the AWS IoT Core interop rows (run.sh --aws, AWSPROV-V01) need, with your AWS CLI
# credentials: a P-256 device key generated here (it never leaves this host) and a certificate
# issued from its CSR, set ACTIVE; an IoT policy allowing only iot:Connect for client ids
# ssf-v01-*, attached to it; Amazon Root CA 1 and 3; the account's iot:Data-ATS endpoint name.
# Everything goes to .cache/aws/ (git-ignored, mode 700), or $SSF_AWS_DIR outside the repository.
# Each AWS resource is recorded in state.env before or as it is created; aws-teardown.sh removes
# them all.
#
# Stops (exit 3) without creating anything if the endpoint's TLS security policy has no TLS 1.3,
# since changing it affects every device on the account (see README.md), and (exit 4) if the
# policy cannot be read, unless --force.
#
#   unittest/tools/tlsc-interop/aws-setup.sh [--dry-run] [--force]
#     --dry-run  prints the AWS calls, makes none and writes nothing
#     --force    goes on when the endpoint's TLS security policy cannot be read
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../../.." && pwd)
CACHE="$HERE/.cache"
DIR=${SSF_AWS_DIR:-$CACHE/aws}
DRY=""; FORCE=""
for a in "$@"; do
  case "$a" in
    --dry-run) DRY=1 ;;
    --force) FORCE=1 ;;
    *) echo "usage: $0 [--dry-run] [--force]"; exit 2 ;;
  esac
done

# q PLACEHOLDER CMD...: runs CMD, or in a dry run prints it and outputs PLACEHOLDER
q(){ local p=$1; shift; if [ -n "$DRY" ]; then echo "+ $*" >&2; echo "$p"; else "$@"; fi; }

for c in openssl curl python3; do command -v $c > /dev/null || { echo "missing: $c"; exit 2; }; done
[ -n "$DRY" ] || command -v aws > /dev/null || { echo "missing: aws (AWS CLI v2)"; exit 2; }

# The key and the account's names may only go where git will not pick them up
ABS=$(realpath -m "$DIR")
case "$ABS/" in
  "$CACHE/"*) ;;
  "$ROOT/"*) echo "SSF_AWS_DIR is in the repository but not under $CACHE: refused"; exit 2 ;;
esac
if [ -z "$DRY" ] && [ -e "$DIR/state.env" ]; then
  echo "already set up ($DIR/state.env): run aws-teardown.sh first"; exit 1
fi
if [ -z "$DRY" ] && [ -d "$DIR" ] && [ -n "$(ls -A "$DIR")" ]; then
  echo "$DIR exists and is not empty: refused (aws-teardown.sh clears what setup left)"; exit 1
fi

REGION=${AWS_REGION:-${AWS_DEFAULT_REGION:-$(q '<region>' aws configure get region || true)}}
[ -n "$REGION" ] || { echo "no region: set AWS_REGION or run aws configure"; exit 2; }
EP=$(q '<prefix>-ats.iot.<region>.amazonaws.com' aws iot describe-endpoint --endpoint-type iot:Data-ATS \
     --query endpointAddress --output text --region "$REGION")
TLSPOL=$(q '<policy>' aws iot describe-domain-configuration --domain-configuration-name iot:Data-ATS \
         --query tlsConfig.securityPolicy --output text --region "$REGION" 2> /dev/null || true)
case "$TLSPOL" in
  IoTSecurityPolicy_TLS12_*)
    echo "The iot:Data-ATS endpoint uses $TLSPOL, which has no TLS 1.3; ssftlsc is TLS 1.3 only."
    echo "This changes the endpoint for every device on the account, so it is yours to run:"
    echo "  aws iot update-domain-configuration --domain-configuration-name iot:Data-ATS \\"
    echo "      --tls-config securityPolicy=IoTSecurityPolicy_TLS13_1_2_2022_10"
    echo "Nothing was created."
    exit 3 ;;
  IoTSecurityPolicy_*|"<policy>") echo "endpoint TLS security policy: $TLSPOL" ;;
  *)
    if [ -z "$FORCE" ]; then
      echo "Could not read the endpoint's TLS security policy (${TLSPOL:-no answer}): it may have no"
      echo "TLS 1.3. Check iot:DescribeDomainConfiguration rights, or run again with --force."
      echo "Nothing was created."
      exit 4
    fi
    echo "warning: could not read the endpoint's TLS security policy; going on (--force)" ;;
esac

if [ -n "$DRY" ]; then
  echo "+ copy Amazon Root CA 1 and 3 from the system trust bundle to $DIR" >&2
  echo "+ openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out $DIR/device.key" >&2
  echo "+ openssl req -new -key $DIR/device.key -subj /CN=ssf-v01 -out $DIR/device.csr" >&2
else
  umask 077
  mkdir -p "$DIR"; chmod 700 "$DIR"

  # Amazon Root CA 1 and 3: from the system trust bundle; downloaded only if it has no copy
  BUNDLE=${SSF_AWS_ROOTS_BUNDLE:-}
  if [ -z "$BUNDLE" ]; then
    for b in /etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem /etc/ssl/certs/ca-certificates.crt /etc/ssl/cert.pem; do
      if [ -f "$b" ]; then BUNDLE=$b; break; fi
    done
  fi
  for n in 1 3; do
    out="$DIR/AmazonRootCA$n.pem"
    if [ -f "$BUNDLE" ]; then
      python3 - "$BUNDLE" "CN=Amazon Root CA $n,O=Amazon,C=US" "$out" <<'PY'
import re, subprocess, sys
for pem in re.findall(r'-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----', open(sys.argv[1]).read(), re.S):
    s = subprocess.run(['openssl', 'x509', '-noout', '-subject', '-nameopt', 'RFC2253'], input=pem,
                       capture_output=True, text=True).stdout.strip()
    if s == 'subject=' + sys.argv[2]:
        open(sys.argv[3], 'w').write(pem + '\n'); break
PY
    fi
    if [ ! -s "$out" ]; then
      echo "warning: Amazon Root CA $n is not in the system trust bundle; downloading it (HTTPS only)"
      curl -fsS --proto =https "https://www.amazontrust.com/repository/AmazonRootCA$n.pem" > "$out"
    fi
    subj=$(openssl x509 -in "$out" -noout -subject -nameopt RFC2253)
    issr=$(openssl x509 -in "$out" -noout -issuer -nameopt RFC2253)
    { [ "$subj" = "subject=CN=Amazon Root CA $n,O=Amazon,C=US" ] && [ "${subj#subject=}" = "${issr#issuer=}" ]; } ||
        { echo "AmazonRootCA$n.pem is not the self-signed Amazon Root CA $n; nothing was created in AWS"; exit 1; }
  done

  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$DIR/device.key" 2> /dev/null
  openssl req -new -key "$DIR/device.key" -subj "/CN=ssf-v01" -out "$DIR/device.csr"
fi

[ -n "$DRY" ] || trap 'rc=$?; [ $rc -eq 0 ] || echo "setup failed part way: run aws-teardown.sh to remove what it created"; exit $rc' EXIT
CERT=$(q '{"certificateArn": "arn:aws:iot:<region>:<account>:cert/<id>", "certificateId": "<id>", "certificatePem": ""}' \
       aws iot create-certificate-from-csr --certificate-signing-request "file://$DIR/device.csr" \
       --set-as-active --output json --region "$REGION")
field(){ python3 -c 'import json, sys; print(json.loads(sys.stdin.read())[sys.argv[1]], end="")' "$1" <<< "$CERT"; }
CERT_ARN=$(field certificateArn); CERT_ID=$(field certificateId)
[ -n "$DRY" ] || printf 'REGION=%s\nCERT_ARN=%s\nCERT_ID=%s\n' "$REGION" "$CERT_ARN" "$CERT_ID" > "$DIR/state.env"
if [ -z "$DRY" ]; then
  field certificatePem > "$DIR/device.pem"
  [ "$(openssl x509 -in "$DIR/device.pem" -noout -pubkey)" = "$(openssl pkey -in "$DIR/device.key" -pubout)" ] ||
      { echo "the issued certificate does not match the key"; false; }
fi

# arn:PARTITION:iot:REGION:ACCOUNT:cert/ID names where the certificate lives; the policy matches it
IFS=: read -r _ PART _ CREGION ACCOUNT _ <<< "$CERT_ARN"
POLICY_NAME="ssf-v01-${CERT_ID:0:12}"
POLICY_DOC=$(printf '{"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "iot:Connect", "Resource": "arn:%s:iot:%s:%s:client/ssf-v01-*"}]}' "$PART" "$CREGION" "$ACCOUNT")
if [ -z "$DRY" ]; then
  echo "$POLICY_DOC" > "$DIR/policy.json"
  echo "POLICY_NAME=$POLICY_NAME" >> "$DIR/state.env"
fi
q '' aws iot create-policy --policy-name "$POLICY_NAME" --policy-document "file://$DIR/policy.json" \
     --region "$REGION" > /dev/null
[ -n "$DRY" ] || echo "ATTACHED=1" >> "$DIR/state.env"
q '' aws iot attach-policy --policy-name "$POLICY_NAME" --target "$CERT_ARN" --region "$REGION"
[ -n "$DRY" ] || echo "$EP" > "$DIR/endpoint.txt"

echo "ready: certificate ${CERT_ID:0:12}..., policy $POLICY_NAME, files in $DIR"
echo "next:  unittest/tools/tlsc-interop/run.sh --aws --only aws    then: unittest/tools/tlsc-interop/aws-teardown.sh"
