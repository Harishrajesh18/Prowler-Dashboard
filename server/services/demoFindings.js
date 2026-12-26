import { enrichFinding } from '../reports/knowledgeBase.js';

function seededRand(seedStr) {
  let h = 2166136261;
  for (let i = 0; i < seedStr.length; i++) {
    h ^= seedStr.charCodeAt(i);
    h = Math.imul(h, 16777619);
  }
  return () => {
    h += 0x6d2b79f5;
    let t = Math.imul(h ^ (h >>> 15), 1 | h);
    t ^= t + Math.imul(t ^ (t >>> 7), 61 | t);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

const FINDING_CATALOG = [
  // CRITICAL
  { service: 'ec2', severity: 'CRITICAL', title: 'Ensure no security groups allow ingress from 0.0.0.0/0 or ::/0 to all ports.', uid: (i) => `sg-0ab97894fdac${String(1000 + i)}`, name: (i) => `open-app-sg-${i}`, risk: 'Unrestricted inbound traffic allows attackers to probe every TCP/UDP port directly from the internet.' },
  { service: 'iam', severity: 'CRITICAL', title: 'Ensure only hardware MFA is enabled for the root account', uid: () => 'root-account-mfa', name: () => 'Root Account - MFA', risk: 'Compromise of root credentials without hardware MFA yields complete control over the AWS account.' },
  { service: 'ecs', severity: 'CRITICAL', title: 'ECS task definition has no secrets in environment variables', uid: (i) => `collector-task-${i}:2`, name: (i) => `Task Definition - collector-${i}:2`, risk: 'Plaintext secrets in container env vars can leak via logs, describe APIs, or container escape.' },
  { service: 'rds', severity: 'CRITICAL', title: 'Ensure RDS database instances are not publicly accessible', uid: (i) => `prod-core-db-${i}`, name: (i) => `DB Instance - prod-core-db-${i}`, risk: 'Publicly accessible database exposes data directly to brute-force and exploit attempts.' },
  // HIGH
  { service: 'ec2', severity: 'HIGH', title: 'Ensure no security groups allow ingress from 0.0.0.0/0 or ::/0 to SSH port 22.', uid: (i) => `sg-095b0b2007e${String(2000 + i)}`, name: (i) => `bastion-sg-${i}`, risk: 'Public SSH exposure invites automated credential stuffing and zero-day SSH exploitation.' },
  { service: 'ec2', severity: 'HIGH', title: 'Check if EC2 Instance Metadata Service Version 2 (IMDSv2) is Enabled and Required.', uid: (i) => `i-06ff3f57e578${String(3000 + i)}`, name: (i) => `APP-SRV-0${i}`, risk: 'IMDSv1 is vulnerable to SSRF attacks that steal temporary IAM role credentials.' },
  { service: 'ec2', severity: 'HIGH', title: 'Check for EC2 Instances Using Outdated AMIs', uid: (i) => `i-00b8145b7f43${String(4000 + i)}`, name: (i) => `CODEBEAM-0${i}`, risk: 'Outdated AMIs lack OS security patches and vendor hardening updates.' },
  { service: 'ec2', severity: 'HIGH', title: 'Check if EC2 instances managed by Systems Manager are compliant with patching requirements.', uid: (i) => `i-04ecc058efc9${String(5000 + i)}`, name: (i) => `PRD-DB-NODE-0${i}`, risk: 'Missing patches expose running workloads to known CVEs.' },
  { service: 'iam', severity: 'HIGH', title: 'Ensure multi-factor authentication (MFA) is enabled for all IAM users that have a console password.', uid: (i) => `iam-user-ops-${i}`, name: (i) => `User - ops_user_${i}`, risk: 'Single-factor console access allows account takeover via phished or weak passwords.' },
  { service: 'iam', severity: 'HIGH', title: 'Ensure no IAM Inline policies allow actions that may lead into Privilege Escalation', uid: (i) => `role-deploy-${i}`, name: (i) => `Role - app-deploy-role-${i}`, risk: 'Overly permissive IAM actions enable lateral movement and full admin escalation.' },
  { service: 'iam', severity: 'HIGH', title: 'Ensure IAM Service Roles prevents against a cross-service confused deputy attack', uid: (i) => `role-service-${i}`, name: (i) => `Role - backup-service-role-${i}`, risk: 'Missing SourceAccount/SourceArn conditions let other accounts abuse service role trust.' },
  { service: 's3', severity: 'HIGH', title: 'Check S3 Account Level Public Access Block.', uid: () => 's3-account-pab', name: () => 'S3 Account - Public Access Block', risk: 'Buckets without account-level public access block risk accidental public data exposure.' },
  { service: 's3', severity: 'HIGH', title: 'Ensure that general-purpose bucket policies restrict access to other AWS accounts.', uid: (i) => `client-data-backup-${i}`, name: (i) => `Bucket - client-data-backup-${i}`, risk: 'Unrestricted cross-account principals can read or exfiltrate stored data.' },
  { service: 'sns', severity: 'HIGH', title: 'Ensure there are no SNS Topics unencrypted', uid: (i) => `critical-alerts-topic-${i}`, name: (i) => `Topic - critical-alerts-${i}`, risk: 'Unencrypted SNS topics expose sensitive operational alerts at rest.' },
  { service: 'guardduty', severity: 'HIGH', title: 'GuardDuty detector is enabled and not suspended', uid: (i) => `guardduty-detector-${i}`, name: (i) => `GuardDuty Detector - ${i}`, risk: 'Disabling GuardDuty blinds threat detection for suspicious API and network activity.' },
  { service: 'ecs', severity: 'HIGH', title: 'ECS task definition has all containers with read-only root filesystems', uid: (i) => `web-api-task-${i}:4`, name: (i) => `Task Definition - web-api-${i}:4`, risk: 'Writable root filesystems allow compromised containers to persist malware binaries.' },
  { service: 'acm', severity: 'HIGH', title: 'ACM certificate expires in more than the configured threshold of days', uid: (i) => `cert-api-gateway-${i}`, name: (i) => `Certificate - api.domain-${i}.com`, risk: 'Expiring TLS certificates cause outages and insecure client warnings.' },
  // MEDIUM
  { service: 'ec2', severity: 'MEDIUM', title: 'Ensure there are no EBS Volumes unencrypted.', uid: (i) => `vol-026bde9c1c0${String(1000 + i)}`, name: (i) => `vol-data-${i}`, risk: 'Unencrypted EBS volumes violate data-at-rest protection standards.' },
  { service: 'ec2', severity: 'MEDIUM', title: 'Check if EBS snapshots exists.', uid: (i) => `vol-05ac4ac73c9${String(2000 + i)}`, name: (i) => `vol-root-${i}`, risk: 'Volumes without snapshots risk permanent data loss during failure or accidental deletion.' },
  { service: 's3', severity: 'MEDIUM', title: 'Check if S3 buckets have object versioning enabled', uid: (i) => `app-logs-bucket-${i}`, name: (i) => `Bucket - app-logs-${i}`, risk: 'Without versioning, accidental overwrites or ransomware deletes cannot be reverted.' },
  { service: 's3', severity: 'MEDIUM', title: 'Check if S3 buckets have secure transport policy.', uid: (i) => `assets-static-bucket-${i}`, name: (i) => `Bucket - assets-static-${i}`, risk: 'Missing SecureTransport deny allows unencrypted HTTP requests.' },
  { service: 's3', severity: 'MEDIUM', title: 'Check if S3 buckets have KMS encryption enabled.', uid: (i) => `telemetry-bucket-${i}`, name: (i) => `Bucket - telemetry-${i}`, risk: 'SSE-KMS provides tighter key policy control and CloudTrail auditability.' },
  { service: 'iam', severity: 'MEDIUM', title: 'Ensure access keys are rotated every 90 days or less', uid: (i) => `svc-backup-user-${i}`, name: (i) => `User - svc_backup_${i}`, risk: 'Long-lived static keys widen the blast radius if leaked.' },
  { service: 'kms', severity: 'MEDIUM', title: 'Ensure rotation for customer created KMS CMKs is enabled.', uid: (i) => `kms-cmk-key-${i}`, name: (i) => `KMS Key - app-cmk-${i}`, risk: 'Unrotated keys increase exposure duration if key material is compromised.' },
  { service: 'vpc', severity: 'MEDIUM', title: 'Ensure VPC Flow Logging is Enabled in all VPCs.', uid: (i) => `vpc-03178ea8cde${String(1000 + i)}`, name: (i) => `VPC - prod-main-vpc-${i}`, risk: 'Lack of flow logs prevents forensic investigation of lateral movement.' },
  { service: 'cloudwatch', severity: 'MEDIUM', title: 'CloudWatch log group is encrypted with an AWS KMS key', uid: (i) => `/aws/lambda/app-handler-${i}`, name: (i) => `Log Group - /aws/lambda/app-handler-${i}`, risk: 'Unencrypted application logs may expose sensitive runtime payloads.' },
  { service: 'secretsmanager', severity: 'MEDIUM', title: 'Check if Secrets Manager secret rotation is enabled.', uid: (i) => `db-credentials-secret-${i}`, name: (i) => `Secret - db-credentials-${i}`, risk: 'Static database passwords raise credential compromise risk.' },
  { service: 'elbv2', severity: 'MEDIUM', title: 'Application Load Balancer has a WAF Web ACL attached', uid: (i) => `alb-public-web-${i}`, name: (i) => `ALB - public-web-${i}`, risk: 'Public ALBs without WAF lack protection against SQLi, XSS, and bot traffic.' },
  { service: 'cloudformation', severity: 'MEDIUM', title: 'CloudFormation stack has termination protection enabled', uid: (i) => `stack-core-infra-${i}`, name: (i) => `Stack - core-infra-${i}`, risk: 'Accidental stack deletion can destroy critical production resources.' },
  { service: 'inspector2', severity: 'MEDIUM', title: 'Check if Inspector2 is enabled for Amazon EC2 instances, ECR container images and Lambda functions.', uid: (i) => `inspector2-region-${i}`, name: (i) => `Inspector2 - ${i}`, risk: 'Without Inspector2, CVE vulnerabilities in workloads go undetected.' },
  { service: 'bedrock', severity: 'MEDIUM', title: 'Ensure that model invocation logging is enabled for Amazon Bedrock.', uid: (i) => `bedrock-logging-${i}`, name: (i) => `Bedrock Logging - ${i}`, risk: 'Missing invocation logging prevents AI audit and prompt abuse detection.' },
  // LOW
  { service: 'ec2', severity: 'LOW', title: 'Check if EC2 instances have detailed monitoring enabled.', uid: (i) => `i-03c722f479eb${String(6000 + i)}`, name: (i) => `WORKER-0${i}`, risk: '5-minute basic metrics may miss short traffic spikes or anomalies.' },
  { service: 'ec2', severity: 'LOW', title: 'Ensure there are no Security Groups not being used.', uid: (i) => `sg-unused-0924${String(7000 + i)}`, name: (i) => `sg-unused-${i}`, risk: 'Stale security groups add clutter and audit overhead.' },
  { service: 'cloudtrail', severity: 'LOW', title: 'CloudTrail trail has Insights enabled', uid: (i) => `org-baseline-trail-${i}`, name: (i) => `Trail - org-baseline-trail-${i}`, risk: 'Insights helps detect unusual API error spikes automatically.' },
  { service: 'lambda', severity: 'LOW', title: 'Lambda function is deployed inside a VPC', uid: (i) => `fn-notify-worker-${i}`, name: (i) => `Function - notify-worker-${i}`, risk: 'VPC attachment enables private resource access where required.' },
  { service: 'accessanalyzer', severity: 'LOW', title: 'IAM Access Analyzer is enabled', uid: (i) => `access-analyzer-${i}`, name: (i) => `Access Analyzer - ${i}`, risk: 'Helps detect unintended external or cross-account resource sharing.' },
];

export function generateDemoFindings({ accountId, regions = ['ap-south-1'], seedSuffix = '' }) {
  const rand = seededRand(`${accountId}-${seedSuffix}`);
  const activeRegions = regions && regions.length ? regions : ['ap-south-1'];
  const findings = [];

  for (const item of FINDING_CATALOG) {
    let minCount = 0;
    let maxCount = 3;
    if (item.severity === 'CRITICAL') {
      minCount = 0;
      maxCount = rand() > 0.35 ? 2 : 0;
    } else if (item.severity === 'HIGH') {
      minCount = 1;
      maxCount = 4;
    } else if (item.severity === 'MEDIUM') {
      minCount = 1;
      maxCount = 5;
    } else {
      minCount = 1;
      maxCount = 3;
    }

    const count = Math.floor(rand() * (maxCount - minCount + 1)) + minCount;
    for (let i = 1; i <= count; i++) {
      const region = activeRegions[Math.floor(rand() * activeRegions.length)];
      const uid = item.uid(i);
      const enriched = enrichFinding({
        service_name: item.service,
        check_title: item.title,
        resource_uid: uid,
      });
      findings.push({
        service_name: item.service,
        check_title: item.title,
        severity: item.severity,
        status: 'FAIL',
        resource_uid: uid,
        resource_name: item.name(i),
        region,
        risk: item.risk,
        remediation_text: enriched.remediation_text,
        cost_impact: enriched.cost_impact,
        infra_impact: enriched.infra_impact,
      });
    }
  }

  // Guarantee deterministic variety across accounts (at least 1 critical for high-risk simulation accounts)
  const critCount = findings.filter((f) => f.severity === 'CRITICAL').length;
  if (critCount === 0 && rand() > 0.25) {
    const item = FINDING_CATALOG[0];
    const uid = item.uid(99);
    const enriched = enrichFinding({ service_name: item.service, check_title: item.title, resource_uid: uid });
    findings.push({
      service_name: item.service,
      check_title: item.title,
      severity: 'CRITICAL',
      status: 'FAIL',
      resource_uid: uid,
      resource_name: 'edge-exposed-sg',
      region: activeRegions[0],
      risk: item.risk,
      remediation_text: enriched.remediation_text,
      cost_impact: enriched.cost_impact,
      infra_impact: enriched.infra_impact,
    });
  }

  return findings;
}
