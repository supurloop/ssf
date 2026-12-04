#!/bin/bash
# Removes what aws-setup.sh created, as recorded in .cache/aws/state.env (or $SSF_AWS_DIR):
# detaches and deletes the policy, makes the certificate INACTIVE and deletes it, then deletes the
# files setup wrote, the device key included. Each step done (or already done: not found) is
# dropped from state.env, so after a failure running it again finishes the rest.
#
#   unittest/tools/tlsc-interop/aws-teardown.sh [--dry-run]  --dry-run prints the AWS calls, makes none
set -uo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../../.." && pwd)
CACHE="$HERE/.cache"
DIR=${SSF_AWS_DIR:-$CACHE/aws}
FILES="state.env device.key device.csr device.pem policy.json endpoint.txt AmazonRootCA1.pem AmazonRootCA3.pem"
DRY=""
case "${1:-}" in
  --dry-run) DRY=1 ;;
  "") ;;
  *) echo "usage: $0 [--dry-run]"; exit 2 ;;
esac
ABS=$(realpath -m "$DIR")
case "$ABS/" in
  "$CACHE/"*) ;;
  "$ROOT/"*) echo "SSF_AWS_DIR is in the repository but not under $CACHE: refused"; exit 2 ;;
esac

# Only the files setup writes are removed, then the directory if that leaves it empty
clear_files(){ local f; for f in $FILES; do rm -f "$DIR/$f"; done; rmdir "$DIR" 2> /dev/null || true; }

if [ ! -e "$DIR/state.env" ]; then
  [ -n "$DRY" ] || clear_files
  echo "nothing to tear down in AWS"; exit 0
fi

REGION=""; CERT_ARN=""; CERT_ID=""; POLICY_NAME=""; ATTACHED=""
while IFS='=' read -r k v; do
  case "$k" in
    REGION) REGION=$v ;; CERT_ARN) CERT_ARN=$v ;; CERT_ID) CERT_ID=$v ;;
    POLICY_NAME) POLICY_NAME=$v ;; ATTACHED) ATTACHED=$v ;;
  esac
done < "$DIR/state.env"
[ -n "$DRY" ] || command -v aws > /dev/null || { echo "missing: aws (AWS CLI v2)"; exit 2; }
RARGS=(); [ -z "$REGION" ] || RARGS=(--region "$REGION")

save(){
  [ -n "$DRY" ] && return
  { [ -z "$REGION" ] || echo "REGION=$REGION"; [ -z "$CERT_ARN" ] || echo "CERT_ARN=$CERT_ARN"
    [ -z "$CERT_ID" ] || echo "CERT_ID=$CERT_ID"; [ -z "$POLICY_NAME" ] || echo "POLICY_NAME=$POLICY_NAME"
    [ -z "$ATTACHED" ] || echo "ATTACHED=$ATTACHED"; } > "$DIR/state.env"
}

# aws ARGS...: 0 if done or already gone; retries while AWS still sees the resource in use
call(){
  local i err code
  if [ -n "$DRY" ]; then echo "+ aws $* ${RARGS[*]}"; return 0; fi
  for i in 1 2 3 4 5 6; do
    if err=$(aws "$@" "${RARGS[@]}" 2>&1 > /dev/null); then return 0; fi
    code=$(sed -n 's/.*(\([A-Za-z]*Exception\)).*/\1/p' <<< "$err" | head -n 1)
    case "$code" in
      ResourceNotFoundException) return 0 ;;
      DeleteConflictException) sleep "${SSF_AWS_RETRY_DELAY:-5}" ;;
      *) echo "failed: aws $1 $2 (${code:-error})"; return 1 ;;
    esac
  done
  echo "failed: aws $1 $2 (still in use)"; return 1
}

FAILED=0
if [ -n "$ATTACHED" ]; then
  if call iot detach-policy --policy-name "$POLICY_NAME" --target "$CERT_ARN"; then ATTACHED=""; save; else FAILED=1; fi
fi
if [ -n "$CERT_ID" ] && [ -z "$ATTACHED" ]; then
  if call iot update-certificate --certificate-id "$CERT_ID" --new-status INACTIVE &&
     call iot delete-certificate --certificate-id "$CERT_ID"; then CERT_ID=""; CERT_ARN=""; save; else FAILED=1; fi
fi
if [ -n "$POLICY_NAME" ] && [ -z "$ATTACHED" ]; then
  if call iot delete-policy --policy-name "$POLICY_NAME"; then POLICY_NAME=""; save; else FAILED=1; fi
fi

if [ -n "$DRY" ]; then echo "+ remove $FILES from $DIR"; exit 0; fi
if [ $FAILED -ne 0 ]; then echo "some steps failed; what is left is in $DIR/state.env: run again"; exit 1; fi
clear_files
echo "removed: the certificate, policy and local files"
