import { Anchor, Badge, Group, SimpleGrid, Stack, Text } from '@mantine/core';
import { api } from '../api';
import { usePoll } from '../hooks';
import { duration } from '../format';
import { href } from '../route';
import { Section } from '../components/Section';
import { DaemonControls } from '../components/DaemonControls';

export function Overview() {
  const daemon = usePoll(api.daemon, 5000);
  const sandboxes = usePoll(api.sandboxes, 5000);
  const secrets = usePoll(api.secrets, 5000);
  const creds = usePoll(api.credentials, 10000);

  const running = sandboxes.data?.filter((s) => s.state === 'running') ?? [];
  const unavailable = creds.data?.filter((c) => !c.available) ?? [];

  return (
    <SimpleGrid cols={{ base: 1, md: 2 }}>
      <Section title="Daemon" actions={<DaemonControls onChange={daemon.refresh} />}>
        {daemon.data && (
          <Stack gap={4}>
            <Text>
              Running, pid {daemon.data.pid}, up {duration(Date.now() - new Date(daemon.data.startedAt).getTime())}
            </Text>
            {daemon.data.build && <Text c="dimmed" size="sm">build {daemon.data.build}</Text>}
            <Text c="dimmed" size="sm">
              {daemon.data.service ? `starts at login (${daemon.data.service})` : 'started by hand (bulkhead daemon install starts it at login)'}
            </Text>
            <Text c="dimmed" size="xs">
              Restart picks up a new bulkhead binary; sandboxes are not affected.
            </Text>
          </Stack>
        )}
      </Section>
      <Section title="Sandboxes" actions={<Anchor href={href({ page: 'sandboxes' })}>Manage</Anchor>}>
        {sandboxes.data && (
          <Stack gap={4}>
            <Text>
              {running.length} running of {sandboxes.data.length}
            </Text>
            <Group gap={6}>
              {running.map((s) => (
                <Badge key={s.name} component="a" href={href({ page: 'sandbox', name: s.name })} variant="light" color="green" style={{ cursor: 'pointer' }}>
                  {s.name}
                </Badge>
              ))}
            </Group>
          </Stack>
        )}
      </Section>
      <Section title="Secret store" actions={<Anchor href={href({ page: 'secrets' })}>Manage</Anchor>}>
        {secrets.data &&
          (!secrets.data.initialized ? (
            <Text>Not set up yet.</Text>
          ) : (
            <Stack gap={4}>
              <Group gap="xs">
                <Badge color={secrets.data.locked ? 'red' : 'green'} variant="light">
                  {secrets.data.locked ? 'locked' : 'unlocked'}
                </Badge>
                <Text>{secrets.data.secrets.length} stored</Text>
              </Group>
              <Text c="dimmed" size="sm">
                unlock methods: {secrets.data.methods.join(', ')}
              </Text>
            </Stack>
          ))}
      </Section>
      <Section title="Credentials" actions={<Anchor href={href({ page: 'credentials' })}>Details</Anchor>}>
        {creds.data && (
          <Stack gap={4}>
            <Text>
              {creds.data.length - unavailable.length} of {creds.data.length} available
            </Text>
            {unavailable.length > 0 && (
              <Text c="orange" size="sm">
                unavailable: {unavailable.map((c) => c.name).join(', ')}
              </Text>
            )}
          </Stack>
        )}
      </Section>
    </SimpleGrid>
  );
}
