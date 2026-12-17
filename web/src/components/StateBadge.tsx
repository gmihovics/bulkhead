import { Badge, Group, Tooltip } from '@mantine/core';
import type { State, SupervisorInfo } from '../api';

const colors: Record<State, string> = {
  running: 'green',
  starting: 'blue',
  stopping: 'orange',
  stopped: 'gray',
};

export function StateBadge({ state, supervisor }: { state: State; supervisor?: SupervisorInfo }) {
  const badge = (
    <Badge color={colors[state]} variant="light" style={{ flexShrink: 0, overflow: 'visible' }}>
      {state}
    </Badge>
  );
  if (!supervisor?.outdated) return badge;
  return (
    <Group gap={4} wrap="nowrap">
      {badge}
      <Tooltip label="Started by an older bulkhead: it keeps working with what it has, but takes no credential changes until restarted.">
        <Badge color="orange" variant="outline" style={{ flexShrink: 0 }}>
          restart needed
        </Badge>
      </Tooltip>
    </Group>
  );
}
