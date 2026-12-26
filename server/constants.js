export const AWS_REGIONS = [
  { code: 'us-east-1', name: 'US East (N. Virginia)', group: 'Americas' },
  { code: 'us-east-2', name: 'US East (Ohio)', group: 'Americas' },
  { code: 'us-west-1', name: 'US West (N. California)', group: 'Americas' },
  { code: 'us-west-2', name: 'US West (Oregon)', group: 'Americas' },
  { code: 'ca-central-1', name: 'Canada (Central)', group: 'Americas' },
  { code: 'sa-east-1', name: 'South America (São Paulo)', group: 'Americas' },
  { code: 'eu-west-1', name: 'Europe (Ireland)', group: 'Europe' },
  { code: 'eu-west-2', name: 'Europe (London)', group: 'Europe' },
  { code: 'eu-west-3', name: 'Europe (Paris)', group: 'Europe' },
  { code: 'eu-central-1', name: 'Europe (Frankfurt)', group: 'Europe' },
  { code: 'eu-north-1', name: 'Europe (Stockholm)', group: 'Europe' },
  { code: 'ap-south-1', name: 'Asia Pacific (Mumbai)', group: 'Asia Pacific' },
  { code: 'ap-south-2', name: 'Asia Pacific (Hyderabad)', group: 'Asia Pacific' },
  { code: 'ap-southeast-1', name: 'Asia Pacific (Singapore)', group: 'Asia Pacific' },
  { code: 'ap-southeast-2', name: 'Asia Pacific (Sydney)', group: 'Asia Pacific' },
  { code: 'ap-northeast-1', name: 'Asia Pacific (Tokyo)', group: 'Asia Pacific' },
  { code: 'ap-northeast-2', name: 'Asia Pacific (Seoul)', group: 'Asia Pacific' },
  { code: 'me-south-1', name: 'Middle East (Bahrain)', group: 'Middle East & Africa' },
  { code: 'me-central-1', name: 'Middle East (UAE)', group: 'Middle East & Africa' },
  { code: 'af-south-1', name: 'Africa (Cape Town)', group: 'Middle East & Africa' },
];

export const AUTH_METHODS = {
  IAM_USER: 'IAM_USER',
  CENTRALIZED_IAM_USER: 'CENTRALIZED_IAM_USER',
  IAM_ROLE: 'IAM_ROLE',
};

export const ROLES = {
  ADMIN: 'ADMIN',
  ANALYST: 'ANALYST',
  VIEWER: 'VIEWER',
};

export const SEVERITY_ORDER = {
  CRITICAL: 1,
  HIGH: 2,
  MEDIUM: 3,
  LOW: 4,
};
