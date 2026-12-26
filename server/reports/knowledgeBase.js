/**
 * Enriches Prowler findings with executive Remediation, Cost Impact, and Infra Impact
 * matching the style of the single-account and multi-account HTML security reports.
 */
const RULES = [
  {
    match: /0\.0\.0\.0\/0.*all ports/i,
    rec: 'Remove 0.0.0.0/0 all-ports rule → aws ec2 revoke-security-group-ingress --group-id <sg> --ip-permissions IpProtocol=-1,IpRanges=[{CidrIp=0.0.0.0/0}]; add only required ports/sources',
    cost: 'No cost impact',
    infra: 'All open internet inbound access is removed; required ports and sources must be added back explicitly',
  },
  {
    match: /ssh port 22|tcp port 22/i,
    rec: 'Close SSH to the internet → Remove 0.0.0.0/0:22; use SSM Session Manager or VPN-restricted CIDR',
    cost: 'No cost impact',
    infra: 'SSH from the internet stops; admins connect through SSM Session Manager or VPN',
  },
  {
    match: /rdp port 3389|tcp port 3389/i,
    rec: 'Close RDP to the internet → Remove 0.0.0.0/0:3389; use SSM Fleet Manager or VPN-restricted CIDR',
    cost: 'No cost impact',
    infra: 'RDP from the internet stops; admins connect through SSM or corporate VPN',
  },
  {
    match: /0\.0\.0\.0\/0|::\/0.*any port/i,
    rec: 'Restrict internet-open ports → Replace 0.0.0.0/0 with specific CIDRs/SG references; front web apps with ALB+WAF',
    cost: 'Adds WAF charges only if a WAF is put in front',
    infra: 'Inbound access is limited to specific CIDRs or SGs; external clients must be allow-listed',
  },
  {
    match: /imdsv2/i,
    rec: 'Enforce IMDSv2 (tokens required) → aws ec2 modify-instance-metadata-options --instance-id <id> --http-tokens required --http-endpoint enabled',
    cost: 'No cost impact',
    infra: 'Instance metadata needs session tokens; apps, agents or SDKs using IMDSv1 must be updated',
  },
  {
    match: /ebs.*unencrypted|volume.*encrypt/i,
    rec: 'Encrypt the EBS volume → Snapshot → copy with --encrypted (KMS) → create volume → swap on instance',
    cost: 'Adds small KMS key and temporary snapshot storage charges',
    infra: 'Volume is replaced with an encrypted copy; device mapping and mount points must be checked',
  },
  {
    match: /ebs.*snapshot/i,
    rec: 'Create backups for the volume → Add volume to AWS Backup plan / DLM policy',
    cost: 'Adds snapshot storage charges',
    infra: 'Volume is added to a backup plan; no change to the instance',
  },
  {
    match: /outdated ami/i,
    rec: 'Move to a current supported AMI → Create new AMI/launch from latest vendor AMI, migrate workload',
    cost: 'No cost impact',
    infra: 'Workload is redeployed on a new AMI; OS, packages and app compatibility must be checked',
  },
  {
    match: /patching|patch baseline/i,
    rec: 'Apply missing patches → Run AWS-RunPatchBaseline via SSM Patch Manager / Maintenance Window',
    cost: 'No cost impact',
    infra: 'OS and package versions change; apps must be checked after patching',
  },
  {
    match: /detailed monitoring/i,
    rec: 'Enable detailed (1-min) monitoring → aws ec2 monitor-instances --instance-ids <id>',
    cost: 'Adds CloudWatch metric charges for each instance',
    infra: 'Adds 1-minute metrics; no change to instance configuration',
  },
  {
    match: /hardware mfa.*root/i,
    rec: 'Enable hardware MFA on root → Register a hardware/FIDO2 MFA device on the root user',
    cost: 'Adds cost of a hardware MFA device',
    infra: 'Root sign-in requires the physical device',
  },
  {
    match: /mfa.*console|mfa is enabled/i,
    rec: 'Enable MFA for console users → Assign virtual/FIDO2 MFA; enforce MFA via policy condition',
    cost: 'No cost impact',
    infra: 'Console sign-in requires MFA',
  },
  {
    match: /privilege escalation/i,
    rec: 'Remove privilege-escalation actions from policy → Remove iam:PassRole/CreatePolicyVersion/AttachRolePolicy etc. or scope by resource/condition',
    cost: 'No cost impact',
    infra: 'Automation relying on those IAM actions must be reviewed',
  },
  {
    match: /administratoraccess|full "\*:\*"/i,
    rec: 'Remove full-admin policy → Detach AdministratorAccess; attach least-privilege policy built from IAM Access Analyzer',
    cost: 'No cost impact',
    infra: 'Identity loses admin rights; required permissions must be granted explicitly',
  },
  {
    match: /confused deputy/i,
    rec: 'Add confused-deputy conditions to service role trust → Add aws:SourceAccount / aws:SourceArn conditions to trust policy',
    cost: 'No cost impact',
    infra: 'Service can assume role only on behalf of this account/resource',
  },
  {
    match: /rotated every 90 days|access keys/i,
    rec: 'Rotate access keys → Create new key, update apps, deactivate then delete old key',
    cost: 'No cost impact',
    infra: 'Apps/scripts using the old key must be updated',
  },
  {
    match: /secrets in environment variables/i,
    rec: 'Move secrets out of environment variables → Store values in Secrets Manager / SSM Parameter Store and reference via "secrets" block (valueFrom)',
    cost: 'Adds Secrets Manager / Parameter Store charges per secret',
    infra: 'Task execution role needs secretsmanager/ssm read access; exposed credentials must be rotated',
  },
  {
    match: /read-only root filesystem/i,
    rec: 'Set read-only root filesystem for containers → Set "readonlyRootFilesystem": true; mount writable volumes only where needed',
    cost: 'No cost impact',
    infra: 'Containers can no longer write to root FS; app write paths must use mounted volumes',
  },
  {
    match: /public access block/i,
    rec: 'Enable Block Public Access → Set BlockPublicAcls, IgnorePublicAcls, BlockPublicPolicy, RestrictPublicBuckets to true',
    cost: 'No cost impact',
    infra: 'Public access to bucket(s) is blocked; verify no intentionally public assets break',
  },
  {
    match: /s3.*versioning/i,
    rec: 'Enable object versioning → aws s3api put-bucket-versioning --bucket <b> --versioning-configuration Status=Enabled',
    cost: 'Adds storage charges for noncurrent versions',
    infra: 'Overwritten/deleted objects are kept as versions; add lifecycle to expire old versions',
  },
  {
    match: /s3.*kms|bucket.*encrypt/i,
    rec: 'Use SSE-KMS encryption → Set default bucket encryption to SSE-KMS (CMK) with Bucket Key enabled',
    cost: 'Adds KMS key and request charges',
    infra: 'Readers/writers need kms:Decrypt/GenerateDataKey on the key',
  },
  {
    match: /secure transport|https-only/i,
    rec: 'Enforce HTTPS-only access → Add bucket policy Deny when "aws:SecureTransport":"false"',
    cost: 'No cost impact',
    infra: 'Clients using plain HTTP are blocked',
  },
  {
    match: /rds.*publicly accessible/i,
    rec: 'Disable public accessibility on RDS → aws rds modify-db-instance --no-publicly-accessible',
    cost: 'No cost impact',
    infra: 'External internet connections to the DB are blocked; use VPC/VPN/bastion',
  },
  {
    match: /rds.*encrypt/i,
    rec: 'Enable RDS encryption at rest → Snapshot DB, copy with KMS encryption, restore new encrypted instance',
    cost: 'Adds minimal KMS charges',
    infra: 'Cutover downtime required to switch endpoints to the encrypted instance',
  },
  {
    match: /kms.*rotation/i,
    rec: 'Enable KMS key rotation → aws kms enable-key-rotation --key-id <key>',
    cost: 'No cost impact',
    infra: 'New key material generated yearly; existing data stays decryptable',
  },
  {
    match: /sns.*unencrypted/i,
    rec: 'Encrypt SNS topic with KMS → aws sns set-topic-attributes --attribute-name KmsMasterKeyId --attribute-value <key>',
    cost: 'Adds KMS request charges',
    infra: 'Publishers need kms:GenerateDataKey/Decrypt on the key',
  },
  {
    match: /guardduty/i,
    rec: 'Enable GuardDuty detector and required protection features in the region',
    cost: 'Adds GuardDuty event/GB analysis charges',
    infra: 'Continuous threat detection runs in the region',
  },
  {
    match: /cloudtrail/i,
    rec: 'Enable multi-region CloudTrail with log file validation, KMS encryption, and CloudWatch Logs delivery',
    cost: 'Adds S3/CloudWatch Logs ingestion charges',
    infra: 'API activity is recorded centrally for auditing and alarms',
  },
  {
    match: /vpc flow log/i,
    rec: 'Enable VPC Flow Logs → aws ec2 create-flow-logs --resource-type VPC --traffic-type ALL',
    cost: 'Adds CloudWatch Logs / S3 storage charges',
    infra: 'Network flow records are captured for forensics and security monitoring',
  },
  {
    match: /secret.*rotation|secrets should be rotated/i,
    rec: 'Enable Secrets Manager rotation → Configure rotation Lambda on a 30–90 day schedule',
    cost: 'Adds Lambda invocation charges',
    infra: 'Apps must fetch secrets at runtime rather than caching old values',
  },
  {
    match: /waf/i,
    rec: 'Attach AWS WAF Web ACL with AWS Managed Rules to the public ALB/CloudFront distribution',
    cost: 'Adds WAF Web ACL and request charges',
    infra: 'Requests matching rules are blocked; tune rules in count mode first',
  },
  {
    match: /default security group/i,
    rec: 'Remove all ingress and egress rules from the default security group',
    cost: 'No cost impact',
    infra: 'Resources using the default SG lose traffic; migrate them to custom SGs first',
  },
  {
    match: /certificate|acm/i,
    rec: 'Renew or re-import ACM certificate before expiry and enable DNS validation auto-renewal',
    cost: 'No cost impact for ACM public certificates',
    infra: 'Listeners using imported certificates must be updated after renewal',
  },
];

export function enrichFinding(finding) {
  const title = String(finding.check_title || '');
  const svc = String(finding.service_name || 'aws').toUpperCase();
  const matched = RULES.find((r) => r.match.test(title));

  return {
    remediation_text: finding.remediation_text || (matched ? matched.rec : `Review ${svc} configuration and remediate: ${title}`),
    cost_impact: finding.cost_impact || (matched ? `[${svc}] ${matched.cost}` : `[${svc}] Minimal or no direct cost impact; verify service pricing before enabling new features`),
    infra_impact: finding.infra_impact || (matched ? `[${svc}] ${matched.infra}` : `[${svc}] Configuration change scoped to ${finding.resource_uid || 'the affected resource'}; validate in staging first`),
  };
}

export function formatServiceLabel(serviceName) {
  const s = String(serviceName || 'other').toLowerCase().trim();
  const map = {
    ec2: 'EC2',
    iam: 'IAM',
    s3: 'S3',
    ecs: 'ECS',
    eks: 'EKS',
    rds: 'RDS',
    kms: 'KMS',
    vpc: 'VPC',
    sns: 'SNS',
    sqs: 'SQS',
    acm: 'ACM',
    dlm: 'DLM',
    drs: 'DRS',
    efs: 'EFS',
    mq: 'MQ',
    ses: 'SES',
    waf: 'WAF',
    ecr: 'ECR',
    elbv2: 'ELBv2',
    cloudtrail: 'CloudTrail',
    cloudwatch: 'CloudWatch',
    cloudformation: 'CloudFormation',
    cloudfront: 'CloudFront',
    guardduty: 'GuardDuty',
    inspector2: 'Inspector2',
    securityhub: 'Security Hub',
    secretsmanager: 'Secrets Manager',
    accessanalyzer: 'Access Analyzer',
    autoscaling: 'Auto Scaling',
    config: 'Config',
    bedrock: 'Bedrock',
    macie: 'Macie',
    networkfirewall: 'Network Firewall',
    athena: 'Athena',
    glue: 'Glue',
    lambda: 'Lambda',
    documentdb: 'DocumentDB',
    route53: 'Route 53',
    backup: 'Backup',
    ssm: 'SSM',
    ssmincidents: 'SSM Incidents',
    wellarchitected: 'Well-Architected',
    account: 'Account',
    dynamodb: 'DynamoDB',
    apigateway: 'API Gateway',
    sagemaker: 'SageMaker',
    elasticache: 'ElastiCache',
  };
  return map[s] || s.replace(/[_-]/g, ' ').replace(/\b\w/g, (c) => c.toUpperCase());
}

export function extractResourceName(resourceUid, fallbackName = '') {
  if (fallbackName) return fallbackName;
  const uid = String(resourceUid || '').trim();
  if (!uid) return 'Account Resource';
  if (uid.startsWith('arn:')) {
    const parts = uid.split(':');
    const tail = parts.slice(5).join(':');
    const seg = tail.split('/').pop();
    return seg || tail || uid;
  }
  return uid;
}
