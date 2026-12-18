import { useState } from 'react';
import { Alert, AppShell, Badge, Button, Code, Group, SimpleGrid, Stack, Text, Title } from '@mantine/core';
import { hasShareToken, isShareDenied, shareApi } from './api';
import { errorMessage, usePoll } from './hooks';
import { dateTime, duration } from './format';
import { Section } from './components/Section';
import { StateBadge } from './components/StateBadge';
import { LogView } from './components/LogView';
import { EgressLog } from './components/EgressLog';
import { SandboxTerminal } from './components/Terminal';

/**
 * The page a share link opens: one sandbox someone shared, read-only, plus
 * a terminal. Served by bulkhead-web's share listener under /s/.
 */
export function ShareApp() {
  const status = usePoll(shareApi.status, 5000);
  const [terminal, setTerminal] = useState(false);

  let body;
  if (!hasShareToken() || isShareDenied(status.error)) {
    body = (
      <Alert color="red" title="This share link does not work">
        It was revoked, has expired, or was not copied whole. Ask whoever shared the sandbox for a new link.
      </Alert>
    );
  } else if (status.error !== undefined) {
    body = (
      <Alert color="red" title="Cannot reach the sandbox">
        {errorMessage(status.error)}. This page retries every few seconds.
      </Alert>
    );
  } else if (status.data) {
    const s = status.data;
    const running = s.state === 'running';
    body = (
      <>
        <Group justify="space-between">
          <Group>
            <Title order={2}>{s.sandbox}</Title>
            <StateBadge state={s.state} />
          </Group>
          <Badge variant="outline" color="gray">
            shared with you
          </Badge>
        </Group>
        <SimpleGrid cols={{ base: 1, sm: 3 }}>
          <Info label="Image" value={s.image} />
          <Info label="Access ends" value={`${dateTime(s.expiresAt)} (in ${duration(new Date(s.expiresAt).getTime() - Date.now())})`} />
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
            <SandboxTerminal id="share" open={shareApi.terminal} onClose={() => setTerminal(false)} />
          ) : (
            <Text size="sm" c="dimmed">
              {running ? (
                <>
                  A login shell in this sandbox. From a terminal instead: <Code>bulkhead connect</Code> with the same link.
                </>
              ) : (
                'The sandbox is not running; its owner can start it.'
              )}
            </Text>
          )}
        </Section>
        <EgressLog load={shareApi.egress} deps={[]} />
        <Section title="Console">
          <LogView load={shareApi.consoleLog} deps={[]} />
        </Section>
      </>
    );
  }

  return (
    <AppShell header={{ height: 52 }} padding="lg">
      <AppShell.Header>
        <Group h="100%" px="md" justify="space-between">
          <Title order={3}>Bulkhead</Title>
          <Text size="sm" c="dimmed">
            shared sandbox
          </Text>
        </Group>
      </AppShell.Header>
      <AppShell.Main>
        <Stack maw={1100} mx="auto">
          {body}
        </Stack>
      </AppShell.Main>
    </AppShell>
  );
}

function Info({ label, value }: { label: string; value: string }) {
  return (
    <div>
      <Text size="xs" c="dimmed">
        {label}
      </Text>
      <Text size="sm">{value}</Text>
    </div>
  );
}
