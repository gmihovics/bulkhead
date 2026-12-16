import { Badge } from '@mantine/core';
import type { State } from '../api';

const colors: Record<State, string> = {
  running: 'green',
  starting: 'blue',
  stopping: 'orange',
  stopped: 'gray',
};

export function StateBadge({ state }: { state: State }) {
  return (
    <Badge color={colors[state]} variant="light" style={{ flexShrink: 0, overflow: "visible" }}>
      {state}
    </Badge>
  );
}
