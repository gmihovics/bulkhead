import { describe, expect, it } from 'vitest';
import { duration, policySummary } from './format';

describe('format', () => {
  it('formats durations', () => {
    expect(duration(0)).toBe('0s');
    expect(duration(61_000)).toBe('1m 1s');
    expect(duration(3_726_000)).toBe('1h 2m');
    expect(duration(90_000_000)).toBe('1d 1h');
    expect(duration(-5)).toBe('0s');
  });

  it('summarizes policies', () => {
    expect(policySummary({ allow: ['a', 'b'] })).toBe('2 hosts');
    expect(policySummary({ allowAll: true, allowPrivate: true })).toBe('any public host + private networks');
  });
});
