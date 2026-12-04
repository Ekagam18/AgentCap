# Deploying AgentCap on Amazon EKS

1. **Cluster**: EKS ≥ 1.29 with the **EKS Pod Identity Agent** add-on and the **VPC CNI network policy**
   feature enabled (`enableNetworkPolicy: "true"` in the VPC CNI add-on configuration), plus the EBS CSI
   driver for the broker PVC (`gp3` StorageClass).
2. **Images**: create ECR repos `agentcap/{broker,gateway,agent,enforcer}`, then
   ```bash
   TAG=v1 LOAD_KIND=0 ./scripts/build_images.sh
   for c in broker gateway agent enforcer; do
     docker tag agentcap/$c:v1 $ACCOUNT.dkr.ecr.$REGION.amazonaws.com/agentcap/$c:v1
     docker push $ACCOUNT.dkr.ecr.$REGION.amazonaws.com/agentcap/$c:v1
   done
   sed -i "s/ACCOUNT_ID/$ACCOUNT/; s/REGION/$REGION/" deploy/k8s/overlays/eks/kustomization.yaml
   ```
3. **IAM** (see `deploy/aws/`):
   - `agentcap-broker-base` role, trust `broker-base-role-trust-pod-identity.json`, inline policy
     `broker-base-policy.json` (only `sts:AssumeRole` on the executor).
   - `agentcap-executor` role, trust `executor-role-trust.json` with `BROKER_PRINCIPAL_ARN` =
     the broker-base role ARN, permissions `executor-role-policy.json` (the maximum any lease can get).
   - Optional: attach `deny-agent-node-role-s3.json` to the node instance role so nodes can never read the data bucket.
   - Require IMDSv2 with hop limit 1 on the node group so pods cannot reach node credentials even before the enforcer attaches.
4. **Pod Identity association**:
   ```bash
   aws eks create-pod-identity-association --cluster-name $CLUSTER --namespace agentcap-system \
     --service-account agentcap-broker --role-arn arn:aws:iam::$ACCOUNT:role/agentcap-broker-base
   ```
   (IRSA alternative: annotate the ServiceAccount in `deploy/k8s/overlays/eks/broker-serviceaccount.yaml`.)
5. **Deploy**: `OVERLAY=eks AWS_ROLE_ARN=arn:aws:iam::$ACCOUNT:role/agentcap-executor AWS_DEFAULT_REGION=$REGION ./scripts/deploy.sh`
6. **Seed** a real bucket: `ALLOWED_S3_BUCKET=<bucket> python scripts/seed_demo_bucket.py` (with admin credentials, from your workstation).
7. **Validate**: `./scripts/demo.sh` and `LIVE_ONLY=1 AGENTCAP_BUCKET=<bucket> ./scripts/run_attacks.sh`; check CloudTrail
   for `AssumeRole` events with `roleSessionName` `agentcap-<lease_id>` (`./scripts/aws_demo.sh cloudtrail`).

The base sets `AGENTCAP_ENV=production`, `WORKLOAD_IDENTITY_MODE=kubernetes`, signed-only leases, Redis
replay state, and `BROKER_REQUIRE_GATEWAY=true`. No static AWS key exists anywhere in the EKS deployment.
