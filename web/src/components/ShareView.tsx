import { useState } from 'react';
import { Alert, Badge, Button, Code, Group, SimpleGrid, Text, Title } from '@mantine/core';
import { isShareDenied, type ShareSource } from '../api';
import { errorMessage, usePoll } from '../hooks';
import { dateTime, duration } from '../format';
import { Section } from './Section';
import { StateBadge } from './StateBadge';
import { LogView } from './LogView';
import { EgressLog } from './EgressLog';
import { SandboxTerminal } from './Terminal';

/**
 * A sandbox someone shared: status and expiry, terminal, read-only egress
 * and console logs. Used by the share page and for imported shares.
 */
export function ShareView({
  id,
  source,
  denied,
  from,
}: {
  id: string;
  source: ShareSource;
  denied: React.ReactNode; // shown when the owner revoked it or it expired
  from?: string; // where it is shared from, for imported shares
}) {
  const status = usePoll(source.status, 5000, [id]);
  const [terminal, setTerminal] = useState(false);

  if (isShareDenied(status.error)) return <>{denied}</>;
  if (status.error !== undefined) {
    return (
      <Alert color="red" title="Cannot reach the sandbox">
        {errorMessage(status.error)}. This page retries every few seconds.
      </Alert>
    );
  }
  if (!status.data) return null;
  const s = status.data;
  const running = s.state === 'running';
  return (
    <>
      <Group justify="space-between">
        <Group>
          <Title order={2}>{s.sandbox}</Title>
          <StateBadge state={s.state} />
        </Group>
        <Badge variant="outline" color="gray">
          shared with you{from ? ` from ${from}` : ''}
        </Badge>
      </Group>
      <SimpleGrid cols={{ base: 1, sm: 3 }}>
        <Info label="Image" value={s.image} />
        <Info
          label="Access ends"
          value={`${dateTime(s.expiresAt)} (in ${duration(new Date(s.expiresAt).getTime() - Date.now())})`}
          warn={new Date(s.expiresAt).getTime() - Date.now() < 10 * 60_000}
        />
        {s.label && <Info label="Shared as" value={s.label} />}
      </SimpleGrid>
      <Section
        title="Terminal"
        actions={
          !terminal && (
            <Button size="xs" disabled={!running} onClick={() => setTerminal(true)}>
              Open terminal
            </Button>
          )
        }
      >
        {terminal ? (
          <SandboxTerminal id={id} open={source.terminal} onClose={() => setTerminal(false)} />
        ) : (
          <Text size="sm" c="dimmed">
            {running ? (
              <>
                A login shell in this sandbox. From a terminal instead: <Code>bulkhead connect</Code>.
              </>
            ) : (
              'The sandbox is not running; its owner can start it.'
            )}
          </Text>
        )}
      </Section>
      <EgressLog load={source.egress} deps={[id]} />
      <Section title="Console">
        <LogView load={source.consoleLog} deps={[id]} />
      </Section>
    </>
  );
}

function Info({ label, value, warn }: { label: string; value: string; warn?: boolean }) {
  return (
    <div>
      <Text size="xs" c="dimmed">
        {label}
      </Text>
      <Text size="sm" c={warn ? 'orange' : undefined} fw={warn ? 600 : undefined}>
        {value}
      </Text>
    </div>
  );
}
