import { useState } from 'react';
import { Alert, Badge, Button, SegmentedControl, Table, Text } from '@mantine/core';
import type { Decision, EgressEntry } from '../api';
import { errorMessage, useAction, usePoll } from '../hooks';
import { Section } from './Section';

const decisionColor: Record<Decision, string> = {
  allowed: 'green',
  denied: 'red',
  revoked: 'orange',
  failed: 'yellow',
  policy: 'blue',
};

/**
 * The sandbox's egress decisions, newest first. With onAllow, denied hosts
 * get an Allow button (the owner's view; shares are read-only).
 */
export function EgressLog({
  load,
  deps,
  onAllow,
}: {
  load: (lines: number) => Promise<EgressEntry[]>;
  deps: unknown[];
  onAllow?: (host: string) => Promise<void>;
}) {
  const [filter, setFilter] = useState('all');
  const log = usePoll(() => load(2000), 3000, deps);
  const [busy, run] = useAction();
  const entries: EgressEntry[] = (log.data ?? [])
    .filter((e) => filter === 'all' || e.decision === 'denied' || e.decision === 'revoked')
    .slice(-200)
    .reverse();
  const allow = async (host: string) => {
    if (!onAllow) return;
    await run(() => onAllow(host), `${host} allowed`);
    log.refresh();
  };
  return (
    <Section
      title="Egress"
      actions={
        <SegmentedControl
          size="xs"
          value={filter}
          onChange={setFilter}
          data={[
            { label: 'All', value: 'all' },
            { label: 'Denied', value: 'denied' },
          ]}
        />
      }
    >
      {log.error !== undefined && <Alert color="red">{errorMessage(log.error)}</Alert>}
      {log.data && entries.length === 0 && <Text size="sm">Nothing yet.</Text>}
      {entries.length > 0 && (
        <Table.ScrollContainer minWidth={600} maxHeight={420}>
          <Table striped>
            <Table.Thead>
              <Table.Tr>
                <Table.Th>Time</Table.Th>
                <Table.Th>Decision</Table.Th>
                <Table.Th>Host</Table.Th>
                <Table.Th>Detail</Table.Th>
                <Table.Th />
              </Table.Tr>
            </Table.Thead>
            <Table.Tbody>
              {entries.map((e, i) => (
                <Table.Tr key={`${e.time}-${i}`}>
                  <Table.Td>
                    <Text size="xs">{new Date(e.time).toLocaleTimeString()}</Text>
                  </Table.Td>
                  <Table.Td>
                    <Badge size="sm" variant="light" color={decisionColor[e.decision]}>
                      {e.decision}
                    </Badge>
                  </Table.Td>
                  <Table.Td>{e.host}</Table.Td>
                  <Table.Td>
                    <Text size="xs" c="dimmed">
                      {e.detail}
                    </Text>
                  </Table.Td>
                  <Table.Td>
                    {onAllow && e.decision === 'denied' && e.host && (
                      <Button size="compact-xs" variant="light" loading={busy} onClick={() => allow(e.host)}>
                        Allow
                      </Button>
                    )}
                  </Table.Td>
                </Table.Tr>
              ))}
            </Table.Tbody>
          </Table>
        </Table.ScrollContainer>
      )}
    </Section>
  );
}
