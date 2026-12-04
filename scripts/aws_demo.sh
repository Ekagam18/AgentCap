#!/usr/bin/env bash
# Live AWS demo: real S3 + STS, broker on this machine, agent with no AWS credentials.
#
# Prereqs: aws CLI v2 logged in as an admin of a sandbox account, python venv with requirements.
#   BUCKET=agentcap-demo-$RANDOM ./scripts/aws_demo.sh setup     # create bucket, roles, broker user
#   BUCKET=...                  ./scripts/aws_demo.sh run       # start AgentCap against real AWS + run the agent
#   BUCKET=...                  ./scripts/aws_demo.sh cloudtrail # show the AssumeRole sessions per lease
#   BUCKET=...                  ./scripts/aws_demo.sh cleanup
set -euo pipefail
cd "$(dirname "$0")/.."
: "${BUCKET:?set BUCKET to a globally unique bucket name}"
REGION=${AWS_DEFAULT_REGION:-us-east-1}
ACCOUNT=$(aws sts get-caller-identity --query Account --output text)
ROLE=agentcap-executor
USER=agentcap-broker
TMP=$(mktemp -d)
sub() { sed -e "s/BUCKET/$BUCKET/g" -e "s/ACCOUNT_ID/$ACCOUNT/g" -e "s#BROKER_PRINCIPAL_ARN#arn:aws:iam::$ACCOUNT:user/$USER#g" "$1"; }

case "${1:-}" in
  setup)
    mkdir -p deploy/.secrets
    if [ "$REGION" = us-east-1 ]; then aws s3api create-bucket --bucket "$BUCKET"
    else aws s3api create-bucket --bucket "$BUCKET" --create-bucket-configuration LocationConstraint="$REGION"; fi
    aws s3api put-public-access-block --bucket "$BUCKET" --public-access-block-configuration \
      BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true
    ALLOWED_S3_BUCKET="$BUCKET" python scripts/seed_demo_bucket.py
    aws iam create-user --user-name "$USER" >/dev/null
    sub deploy/aws/broker-base-policy.json > "$TMP/base.json"
    aws iam put-user-policy --user-name "$USER" --policy-name agentcap-assume-executor --policy-document "file://$TMP/base.json"
    sub deploy/aws/executor-role-trust.json > "$TMP/trust.json"
    sub deploy/aws/executor-role-policy.json > "$TMP/perm.json"
    aws iam create-role --role-name "$ROLE" --assume-role-policy-document "file://$TMP/trust.json" >/dev/null
    aws iam put-role-policy --role-name "$ROLE" --policy-name agentcap-reports-read --policy-document "file://$TMP/perm.json"
    aws iam create-access-key --user-name "$USER" > deploy/.secrets/aws-broker-access-key.json
    chmod 600 deploy/.secrets/aws-broker-access-key.json
    echo "Done. Broker keys in deploy/.secrets/aws-broker-access-key.json (git-ignored). IAM may take ~10 s to propagate."
    ;;
  run)
    KEYS=deploy/.secrets/aws-broker-access-key.json
    export AWS_ACCESS_KEY_ID=$(python -c "import json;print(json.load(open('$KEYS'))['AccessKey']['AccessKeyId'])")
    export AWS_SECRET_ACCESS_KEY=$(python -c "import json;print(json.load(open('$KEYS'))['AccessKey']['SecretAccessKey'])")
    unset AWS_SESSION_TOKEN AWS_PROFILE
    export AWS_ROLE_ARN="arn:aws:iam::$ACCOUNT:role/$ROLE" ALLOWED_S3_BUCKET="$BUCKET"
    USE_REAL_AWS=1 AGENT_DEFAULT_BUCKET="$BUCKET" ./scripts/local_up.sh
    ;;
  cloudtrail)
    echo "AssumeRole sessions created by the broker (one per executed lease, named agentcap-<lease_id>):"
    aws cloudtrail lookup-events --region "$REGION" --max-results 20 \
      --lookup-attributes AttributeKey=EventName,AttributeValue=AssumeRole \
      --query 'Events[].CloudTrailEvent' --output text | python3 -c '
import json, sys
for line in sys.stdin.read().split("\t"):
    line = line.strip()
    if not line: continue
    e = json.loads(line)
    p = e.get("requestParameters") or {}
    if str(p.get("roleSessionName", "")).startswith("agentcap-"):
        print(e["eventTime"], p["roleSessionName"], e.get("errorCode", "OK"))'
    echo
    echo "S3 GetObject is a data event: enable a trail with S3 data events for arn:aws:s3:::$BUCKET/ to see it."
    echo "Match CloudTrail roleSessionName agentcap-<lease_id> with the broker audit log's lease_id."
    ;;
  cleanup)
    aws s3 rm "s3://$BUCKET" --recursive && aws s3api delete-bucket --bucket "$BUCKET"
    aws iam delete-role-policy --role-name "$ROLE" --policy-name agentcap-reports-read || true
    aws iam delete-role --role-name "$ROLE" || true
    for k in $(aws iam list-access-keys --user-name "$USER" --query 'AccessKeyMetadata[].AccessKeyId' --output text); do
      aws iam delete-access-key --user-name "$USER" --access-key-id "$k"; done
    aws iam delete-user-policy --user-name "$USER" --policy-name agentcap-assume-executor || true
    aws iam delete-user --user-name "$USER" || true
    ;;
  *) sed -n '2,10p' "$0"; exit 1 ;;
esac
