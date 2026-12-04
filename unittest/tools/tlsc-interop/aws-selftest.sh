#!/bin/bash
# Checks aws-setup.sh and aws-teardown.sh against stub aws and curl commands: no AWS account, no
# network. The stub aws signs the CSR with a throwaway CA, so the certificate matches the key, and
# can fail a chosen call with a chosen AWS error a chosen number of times.
#
#   unittest/tools/tlsc-interop/aws-selftest.sh
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
mkdir -p "$T/bin"
FAILS=0
ok(){ if eval "$2"; then echo "  ok   $1"; else echo "  FAIL $1"; FAILS=$((FAILS + 1)); fi; }

# Throwaway CA for the stub's certificates; stand-ins for the two Amazon roots, in a stub bundle
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$T/ca.key" -out "$T/ca.pem" \
    -subj "/CN=stub ca" -days 2 2> /dev/null
for n in 1 3; do
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$T/r$n.key" \
      -out "$T/AmazonRootCA$n.pem" -subj "/C=US/O=Amazon/CN=Amazon Root CA $n" -days 2 2> /dev/null
done
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$T/bad.key" \
    -out "$T/bad.pem" -subj "/C=US/O=Amazon/CN=Amazon Root CA 1" -days 2 2> /dev/null
cat "$T/ca.pem" "$T/AmazonRootCA1.pem" "$T/AmazonRootCA3.pem" > "$T/bundle.pem"

cat > "$T/bin/aws" <<'STUB'
#!/bin/bash
echo "aws $*" >> "$STUB_LOG"
a="$*"
# STUB_FAIL="CALL CODE TIMES": that call fails with that AWS error the first TIMES times
if [ -n "${STUB_FAIL:-}" ]; then
  read -r fcall fcode ftimes <<< "$STUB_FAIL"
  if [[ "$a" == "iot $fcall "* ]]; then
    n=$(cat "$STUB_DIR/failcount" 2> /dev/null || echo 0)
    if [ "$n" -lt "$ftimes" ]; then
      echo $((n + 1)) > "$STUB_DIR/failcount"
      echo "An error occurred ($fcode) when calling the X operation: arn:aws:iot:us-east-1:123456789012:secret" >&2
      exit 254
    fi
  fi
fi
case "$a" in
  "configure get region") echo us-east-1 ;;
  "iot describe-endpoint "*) echo abc123example-ats.iot.us-east-1.amazonaws.com ;;
  "iot describe-domain-configuration "*)
    [ "${STUB_TLS_POLICY:-}" = DENIED ] && { echo "An error occurred (AccessDeniedException)" >&2; exit 254; }
    echo "${STUB_TLS_POLICY:-IoTSecurityPolicy_TLS13_1_2_2022_10}" ;;
  "iot create-certificate-from-csr "*)
    csr=${a#*file://}; csr=${csr%% *}
    openssl x509 -req -in "$csr" -CA "$STUB_DIR/ca.pem" -CAkey "$STUB_DIR/ca.key" -days 1 \
        -out "$STUB_DIR/issued.pem" 2> /dev/null || exit 1
    python3 -c 'import json, sys; print(json.dumps({"certificateArn": sys.argv[2], "certificateId":
        "0123456789abcdef0123456789abcdef", "certificatePem": open(sys.argv[1]).read()}))' "$STUB_DIR/issued.pem" \
        "${STUB_ARN:-arn:aws:iot:us-east-1:123456789012:cert/0123456789abcdef0123456789abcdef}" ;;
  "iot create-policy "*)
    [ -n "${STUB_FAIL_POLICY:-}" ] && exit 1
    doc=${a#*file://}; doc=${doc%% *}; cp "$doc" "$STUB_DIR/policy.json"; echo '{}' ;;
  "iot attach-policy "*|"iot detach-policy "*|"iot update-certificate "*|"iot delete-certificate "*|"iot delete-policy "*) ;;
  *) echo "stub aws: unexpected: $a" >&2; exit 1 ;;
esac
STUB
cat > "$T/bin/curl" <<'STUB'
#!/bin/bash
echo "curl $*" >> "$STUB_LOG"
case "$*" in
  *AmazonRootCA1.pem*) cat "${STUB_ROOT1:-$STUB_DIR/AmazonRootCA1.pem}" ;;
  *AmazonRootCA3.pem*) cat "$STUB_DIR/AmazonRootCA3.pem" ;;
  *) exit 22 ;;
esac
STUB
chmod +x "$T/bin/aws" "$T/bin/curl"
export PATH="$T/bin:$PATH" STUB_DIR="$T" STUB_LOG="$T/calls.log" SSF_AWS_DIR="$T/aws"
export SSF_AWS_ROOTS_BUNDLE="$T/bundle.pem" SSF_AWS_RETRY_DELAY=0
unset AWS_REGION AWS_DEFAULT_REGION STUB_FAIL STUB_TLS_POLICY STUB_ARN STUB_ROOT1 STUB_FAIL_POLICY
calls(){ grep -o '^aws iot [a-z-]*' "$STUB_LOG" 2> /dev/null | tr '\n' ' '; }
reset(){ : > "$STUB_LOG"; rm -f "$T/failcount"; }

echo "dry run"
reset
"$HERE/aws-setup.sh" --dry-run > "$T/out" 2>&1; rc=$?
ok "exits 0" '[ $rc -eq 0 ]'
ok "makes no aws calls" '[ ! -s "$STUB_LOG" ]'
ok "writes nothing" '[ ! -e "$SSF_AWS_DIR" ]'
ok "prints the calls it would make" 'grep -q "create-certificate-from-csr" "$T/out" && grep -q "attach-policy" "$T/out"'

echo "setup"
reset
"$HERE/aws-setup.sh" > "$T/out" 2>&1; rc=$?
ok "exits 0" '[ $rc -eq 0 ]'
ok "calls in order" '[ "$(calls)" = "aws iot describe-endpoint aws iot describe-domain-configuration aws iot create-certificate-from-csr aws iot create-policy aws iot attach-policy " ]'
ok "every iot call names the region" '[ "$(grep -c "^aws iot" "$STUB_LOG")" = "$(grep -c "^aws iot .*--region us-east-1" "$STUB_LOG")" ]'
ok "certificate set active" 'grep -q "create-certificate-from-csr .*--set-as-active" "$STUB_LOG"'
ok "attaches the recorded policy to the certificate" 'grep -q "attach-policy --policy-name ssf-v01-0123456789ab --target arn:aws:iot:us-east-1:123456789012:cert/0123456789abcdef0123456789abcdef" "$STUB_LOG"'
ok "endpoint recorded" '[ "$(cat "$SSF_AWS_DIR/endpoint.txt")" = abc123example-ats.iot.us-east-1.amazonaws.com ]'
ok "endpoint name not printed" '! grep -q abc123example "$T/out"'
ok "directory is private (700)" '[ "$(stat -c %a "$SSF_AWS_DIR")" = 700 ]'
ok "every file is private (600)" '[ -z "$(find "$SSF_AWS_DIR" -type f ! -perm 600)" ]'
ok "key is P-256" 'openssl pkey -in "$SSF_AWS_DIR/device.key" -noout -text 2> /dev/null | grep -q "prime256v1\|P-256"'
ok "certificate matches the key" '[ "$(openssl x509 -in "$SSF_AWS_DIR/device.pem" -noout -pubkey)" = "$(openssl pkey -in "$SSF_AWS_DIR/device.key" -pubout)" ]'
ok "roots taken from the trust bundle, not downloaded" 'cmp -s "$SSF_AWS_DIR/AmazonRootCA1.pem" "$T/AmazonRootCA1.pem" && cmp -s "$SSF_AWS_DIR/AmazonRootCA3.pem" "$T/AmazonRootCA3.pem" && ! grep -q "^curl" "$STUB_LOG"'
ok "policy allows only iot:Connect for ssf-v01-* client ids" 'python3 -c "
import json, sys; d = json.load(open(sys.argv[1])); s = d[\"Statement\"]
assert len(s) == 1 and s[0][\"Effect\"] == \"Allow\" and s[0][\"Action\"] == \"iot:Connect\"
assert s[0][\"Resource\"] == \"arn:aws:iot:us-east-1:123456789012:client/ssf-v01-*\"" "$T/policy.json"'
ok "state recorded" 'grep -q "^CERT_ID=0123456789abcdef0123456789abcdef$" "$SSF_AWS_DIR/state.env" && grep -q "^POLICY_NAME=ssf-v01-0123456789ab$" "$SSF_AWS_DIR/state.env" && grep -q "^ATTACHED=1$" "$SSF_AWS_DIR/state.env"'
ok "TLS policy reported" 'grep -q "IoTSecurityPolicy_TLS13_1_2_2022_10" "$T/out"'

echo "setup twice"
reset
"$HERE/aws-setup.sh" > "$T/out" 2>&1; rc=$?
ok "refused" '[ $rc -ne 0 ] && grep -q "aws-teardown.sh" "$T/out"'
ok "makes no aws calls" '[ ! -s "$STUB_LOG" ]'

echo "teardown"
reset
"$HERE/aws-teardown.sh" > "$T/out" 2>&1; rc=$?
ok "exits 0" '[ $rc -eq 0 ]'
ok "calls in order" '[ "$(calls)" = "aws iot detach-policy aws iot update-certificate aws iot delete-certificate aws iot delete-policy " ]'
ok "detaches the recorded policy from the recorded certificate" 'grep -q "detach-policy --policy-name ssf-v01-0123456789ab --target arn:aws:iot:us-east-1:123456789012:cert/0123456789abcdef0123456789abcdef --region us-east-1" "$STUB_LOG"'
ok "certificate made INACTIVE, then deleted" 'grep -q "update-certificate --certificate-id 0123456789abcdef0123456789abcdef --new-status INACTIVE" "$STUB_LOG" && grep -q "delete-certificate --certificate-id 0123456789abcdef0123456789abcdef" "$STUB_LOG"'
ok "deletes the recorded policy" 'grep -q "delete-policy --policy-name ssf-v01-0123456789ab --region us-east-1" "$STUB_LOG"'
ok "local files removed" '[ ! -e "$SSF_AWS_DIR" ]'
reset
"$HERE/aws-teardown.sh" > "$T/out" 2>&1; rc=$?
ok "teardown with nothing set up: exits 0, no calls" '[ $rc -eq 0 ] && [ ! -s "$STUB_LOG" ]'

echo "teardown: still in use, then gone"
"$HERE/aws-setup.sh" > /dev/null 2>&1; reset
STUB_FAIL="delete-certificate DeleteConflictException 2" "$HERE/aws-teardown.sh" > "$T/out" 2>&1; rc=$?
ok "retried until AWS let go" '[ $rc -eq 0 ] && [ "$(grep -c "delete-certificate" "$STUB_LOG")" = 3 ] && [ ! -e "$SSF_AWS_DIR" ]'
"$HERE/aws-setup.sh" > /dev/null 2>&1; reset
STUB_FAIL="detach-policy ResourceNotFoundException 1" "$HERE/aws-teardown.sh" > "$T/out" 2>&1; rc=$?
ok "not found counts as done" '[ $rc -eq 0 ] && [ ! -e "$SSF_AWS_DIR" ]'

echo "teardown: a step fails, then a second run finishes"
"$HERE/aws-setup.sh" > /dev/null 2>&1; reset
STUB_FAIL="delete-policy ThrottlingException 1" "$HERE/aws-teardown.sh" > "$T/out" 2>&1; rc=$?
ok "first run fails" '[ $rc -ne 0 ]'
ok "only the policy is left in the state" '! grep -q "^CERT_ID=\|^ATTACHED=" "$SSF_AWS_DIR/state.env" && grep -q "^POLICY_NAME=" "$SSF_AWS_DIR/state.env"'
ok "the failure names the error, not the account" 'grep -q "ThrottlingException" "$T/out" && ! grep -q "123456789012" "$T/out"'
ok "the key is kept until AWS is clean" '[ -e "$SSF_AWS_DIR/device.key" ]'
: > "$STUB_LOG"
STUB_FAIL="delete-policy ThrottlingException 1" "$HERE/aws-teardown.sh" > "$T/out" 2>&1; rc=$?
ok "second run only deletes the policy, and finishes" '[ $rc -eq 0 ] && [ "$(calls)" = "aws iot delete-policy " ] && [ ! -e "$SSF_AWS_DIR" ]'

echo "endpoint on a TLS 1.2 policy"
reset
STUB_TLS_POLICY=IoTSecurityPolicy_TLS12_1_2_2022_10 "$HERE/aws-setup.sh" > "$T/out" 2>&1; rc=$?
ok "stops with 3" '[ $rc -eq 3 ]'
ok "prints the update command" 'grep -q "update-domain-configuration" "$T/out"'
ok "creates nothing" '! grep -q "create-" "$STUB_LOG" && [ ! -e "$SSF_AWS_DIR" ]'

echo "endpoint policy unreadable"
reset
STUB_TLS_POLICY=DENIED "$HERE/aws-setup.sh" > "$T/out" 2>&1; rc=$?
ok "stops with 4, creates nothing" '[ $rc -eq 4 ] && ! grep -q "create-" "$STUB_LOG" && [ ! -e "$SSF_AWS_DIR" ]'
reset
STUB_TLS_POLICY=DENIED "$HERE/aws-setup.sh" --force > "$T/out" 2>&1; rc=$?
ok "--force goes on with a warning" '[ $rc -eq 0 ] && grep -q "warning" "$T/out"'
"$HERE/aws-teardown.sh" > "$T/out" 2>&1; rc=$?
ok "and tears down" '[ $rc -eq 0 ] && [ ! -e "$SSF_AWS_DIR" ]'

echo "failure after the certificate was created"
reset
STUB_FAIL_POLICY=1 "$HERE/aws-setup.sh" > "$T/out" 2>&1; rc=$?
ok "setup fails, pointing at teardown" '[ $rc -ne 0 ] && grep -q "aws-teardown.sh" "$T/out"'
ok "certificate and policy name recorded" 'grep -q "^CERT_ID=" "$SSF_AWS_DIR/state.env" && grep -q "^POLICY_NAME=" "$SSF_AWS_DIR/state.env"'
reset
"$HERE/aws-teardown.sh" > "$T/out" 2>&1; rc=$?
ok "teardown removes the certificate and the policy" '[ $rc -eq 0 ] && [ "$(calls)" = "aws iot update-certificate aws iot delete-certificate aws iot delete-policy " ]'
ok "local files removed" '[ ! -e "$SSF_AWS_DIR" ]'

echo "roots"
reset
SSF_AWS_ROOTS_BUNDLE=$T/none.pem "$HERE/aws-setup.sh" > "$T/out" 2>&1; rc=$?
ok "no bundle copy: downloaded with a warning" '[ $rc -eq 0 ] && grep -q "^curl .*--proto =https https://www.amazontrust.com/repository/AmazonRootCA1.pem" "$STUB_LOG" && grep -q "warning" "$T/out"'
"$HERE/aws-teardown.sh" > /dev/null 2>&1
reset
STUB_ROOT1=$T/AmazonRootCA3.pem SSF_AWS_ROOTS_BUNDLE=$T/none.pem "$HERE/aws-setup.sh" > "$T/out" 2>&1; rc=$?
ok "wrong certificate refused before anything is created in AWS" '[ $rc -ne 0 ] && ! grep -q "create-" "$STUB_LOG"'
reset
"$HERE/aws-teardown.sh" > "$T/out" 2>&1; rc=$?
ok "teardown clears what was left, with no AWS calls" '[ $rc -eq 0 ] && ! grep -q "^aws iot" "$STUB_LOG" && [ ! -e "$SSF_AWS_DIR" ]'

echo "partition and region from the certificate"
reset
AWS_REGION=us-gov-west-1 STUB_ARN=arn:aws-us-gov:iot:us-gov-west-1:111122223333:cert/0123456789abcdef0123456789abcdef \
    "$HERE/aws-setup.sh" > "$T/out" 2>&1; rc=$?
ok "policy resource matches the certificate's ARN" '[ $rc -eq 0 ] && grep -q "\"arn:aws-us-gov:iot:us-gov-west-1:111122223333:client/ssf-v01-\*\"" "$T/policy.json"'
reset
"$HERE/aws-teardown.sh" > /dev/null 2>&1
ok "teardown uses the recorded region" '[ "$(grep -c "^aws iot" "$STUB_LOG")" = "$(grep -c "^aws iot .*--region us-gov-west-1" "$STUB_LOG")" ]'

echo "where the files may go"
reset
SSF_AWS_DIR=$HERE/aws-test-dir "$HERE/aws-setup.sh" > "$T/out" 2>&1; rc=$?
ok "in the repository but not under .cache: refused" '[ $rc -eq 2 ] && [ ! -e "$HERE/aws-test-dir" ] && [ ! -s "$STUB_LOG" ]'
SSF_AWS_DIR=$HERE "$HERE/aws-teardown.sh" > "$T/out" 2>&1; rc=$?
ok "teardown refuses it too, and deletes nothing" '[ $rc -eq 2 ] && [ -f "$HERE/aws-setup.sh" ]'
mkdir -p "$T/other"; echo keep > "$T/other/mine.txt"
SSF_AWS_DIR=$T/other "$HERE/aws-setup.sh" > "$T/out" 2>&1; rc=$?
ok "an existing directory with other files: refused" '[ $rc -ne 0 ] && [ ! -e "$T/other/device.key" ]'
SSF_AWS_DIR=$T/other "$HERE/aws-teardown.sh" > "$T/out" 2>&1; rc=$?
ok "teardown leaves other files alone" '[ $rc -eq 0 ] && [ -f "$T/other/mine.txt" ]'

if [ $FAILS -eq 0 ]; then echo "aws-selftest: OK"; else echo "aws-selftest: $FAILS FAILED"; fi
[ $FAILS -eq 0 ]
