import { describe, expect, it } from 'vitest';
import { render, screen } from '@testing-library/react';
import { MantineProvider } from '@mantine/core';
import { StateBadge } from './StateBadge';

const wrap = (ui: React.ReactNode) => render(<MantineProvider>{ui}</MantineProvider>);

describe('StateBadge', () => {
  it('flags a sandbox started by an older bulkhead', () => {
    wrap(<StateBadge state="running" supervisor={{ pid: 1, protocol: 0, outdated: true }} />);
    expect(screen.getByText('running')).toBeTruthy();
    expect(screen.getByText('restart needed')).toBeTruthy();
  });

  it('shows only the state otherwise', () => {
    wrap(<StateBadge state="running" supervisor={{ pid: 1, protocol: 1, outdated: false }} />);
    expect(screen.queryByText('restart needed')).toBeNull();
  });
});
