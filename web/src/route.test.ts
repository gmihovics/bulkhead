import { describe, expect, it } from 'vitest';
import { href, parseRoute, type Route } from './route';

describe('routes', () => {
  it('round-trips through the hash', () => {
    const routes: Route[] = [
      { page: 'overview' },
      { page: 'sandboxes' },
      { page: 'sandbox', name: 'my.box_1' },
      { page: 'shared', id: 'ab_C-1' },
      { page: 'secrets' },
      { page: 'credentials' },
      { page: 'shares' },
      { page: 'logs' },
    ];
    for (const r of routes) expect(parseRoute(href(r))).toEqual(r);
  });

  it('falls back to the overview', () => {
    expect(parseRoute('')).toEqual({ page: 'overview' });
    expect(parseRoute('#/nope')).toEqual({ page: 'overview' });
    expect(parseRoute('#token=abc')).toEqual({ page: 'overview' });
  });
});
