import { describe, it, expect } from 'vitest';

import { SEVERITY, SEVERITY_CODES, getSeverity, compareSeverity } from '../utils/severity';
import { formatServiceName } from '../utils/formatters';

describe('severity map', () => {
  it('names every severity with a word', () => {
    expect(SEVERITY_CODES.map(code => SEVERITY[code].label))
      .toEqual(['High', 'Medium', 'Low', 'Informational']);
  });

  it('looks up by code or by word, in any case', () => {
    expect(getSeverity('H').label).toBe('High');
    expect(getSeverity('m').label).toBe('Medium');
    expect(getSeverity('Low').code).toBe('L');
    expect(getSeverity('informational').code).toBe('I');
    expect(getSeverity('Info').code).toBe('I');
  });

  it('gives one colour per severity, the same for code and word', () => {
    expect(getSeverity('Medium').badge).toBe(getSeverity('M').badge);
    expect(getSeverity('Medium').badge).toBe('severity-medium');
    expect(getSeverity('Low').badge).toBe('severity-low');
  });

  it('has one palette: no second set of status or text colours', () => {
    SEVERITY_CODES.forEach(code => {
      expect(SEVERITY[code]).not.toHaveProperty('status');
      expect(SEVERITY[code]).not.toHaveProperty('text');
    });
  });

  it('returns an Unknown entry rather than throwing', () => {
    expect(getSeverity(undefined).label).toBe('Unknown');
    expect(getSeverity('Critical').label).toBe('Unknown');
  });

  it('sorts worst first', () => {
    expect(['L', 'I', 'H', 'M'].sort(compareSeverity)).toEqual(['H', 'M', 'L', 'I']);
  });
});

describe('formatServiceName', () => {
  it('uses AWS names for known services', () => {
    expect(formatServiceName('ec2')).toBe('EC2');
    expect(formatServiceName('s3')).toBe('S3');
    expect(formatServiceName('accessanalyzer')).toBe('Access Analyzer');
    expect(formatServiceName('guardduty')).toBe('GuardDuty');
    expect(formatServiceName('lambda_')).toBe('Lambda');
    expect(formatServiceName('ACM')).toBe('ACM');
  });

  it('title-cases a service it does not know', () => {
    expect(formatServiceName('newservice')).toBe('Newservice');
    expect(formatServiceName('new_thing')).toBe('New Thing');
  });

  it('handles an empty key', () => {
    expect(formatServiceName('')).toBe('');
  });
});
