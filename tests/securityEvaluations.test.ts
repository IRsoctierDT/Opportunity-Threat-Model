import { describe, expect, it } from 'vitest';
import type { PolicyDocument } from '../src/types/security';
import { simulateIamPolicy } from '../src/utils/securityEvaluations';

const policy: PolicyDocument = {
  Version: '2012-10-17',
  Statement: [
    {
      Sid: 'AllowReportBucketRead',
      Effect: 'Allow',
      Action: ['s3:GetObject', 's3:ListBucket'],
      Resource: 'arn:aws:s3:::reports/*',
    },
    {
      Sid: 'AllowAllEc2Describe',
      Effect: 'Allow',
      Action: 'ec2:Describe*',
      Resource: '*',
    },
    {
      Sid: 'DenyPayrollPrefix',
      Effect: 'Deny',
      Action: 's3:*',
      Resource: 'arn:aws:s3:::reports/payroll/*',
    },
  ],
};

describe('simulateIamPolicy', () => {
  it('allows an action and resource matched by an Allow statement', () => {
    const result = simulateIamPolicy(policy, 's3:GetObject', 'arn:aws:s3:::reports/q3.pdf');
    expect(result.decision).toBe('Allowed');
    expect(result.matchedSid).toBe('AllowReportBucketRead');
  });

  it('lets an explicit Deny win over a matching Allow', () => {
    const result = simulateIamPolicy(policy, 's3:GetObject', 'arn:aws:s3:::reports/payroll/april.csv');
    expect(result.decision).toBe('Explicit Deny');
    expect(result.matchedSid).toBe('DenyPayrollPrefix');
  });

  it('falls back to an implicit deny when nothing matches', () => {
    const result = simulateIamPolicy(policy, 'iam:PassRole', 'arn:aws:iam::123456789012:role/Admin');
    expect(result.decision).toBe('Implicit Deny');
    expect(result.matchedSid).toBeUndefined();
  });

  it('expands wildcards in actions and matches case-insensitively', () => {
    expect(simulateIamPolicy(policy, 'ec2:DescribeInstances', '*').decision).toBe('Allowed');
    expect(simulateIamPolicy(policy, 'EC2:describeinstances', '*').decision).toBe('Allowed');
    expect(simulateIamPolicy(policy, 'ec2:TerminateInstances', '*').decision).toBe('Implicit Deny');
  });

  it('does not let a wildcard cross into a different bucket', () => {
    const result = simulateIamPolicy(policy, 's3:GetObject', 'arn:aws:s3:::reports-archive/q3.pdf');
    expect(result.decision).toBe('Implicit Deny');
  });

  it('trims input and treats an empty resource as "*"', () => {
    expect(simulateIamPolicy(policy, '  ec2:DescribeVpcs  ', '   ').decision).toBe('Allowed');
  });
});
